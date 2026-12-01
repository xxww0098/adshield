use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum CompatibilityMode {
    LocalVpn,
    Sharing,
    Paused,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MobilePairing {
    port: u16,
    key: String,
    pub mode: CompatibilityMode,
}

impl std::fmt::Debug for MobilePairing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MobilePairing")
            .field("port", &self.port)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

impl MobilePairing {
    pub(super) fn restore<'de, D>(deserializer: D) -> Result<Option<Self>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // A damaged or newer pairing must not discard the rest of the user's settings.
        let value = serde_json::Value::deserialize(deserializer)?;
        Ok(serde_json::from_value::<Self>(value).ok().filter(|p| {
            p.port >= 1024 && p.key.len() == 48 && p.key.bytes().all(|b| b.is_ascii_hexdigit())
        }))
    }
}

#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CompatibilityStatus {
    Unavailable,
    Preparing,
    MissingLists,
    Waiting,
    Fetched,
}

impl AppController {
    pub(crate) fn set_compatibility_mode(&self, mode: CompatibilityMode) {
        if !self.is_mobile() {
            return;
        }
        if mode == CompatibilityMode::Sharing {
            if self.protection_enabled.get_untracked()
                || self.ios_requested.get_untracked().is_some()
            {
                if self.protection_enabled.get_untracked()
                    && self.ios_requested.get_untracked().is_none()
                {
                    self.show_status_toast(self.lang_untracked().compat_pause_local_first());
                }
                return;
            }
            if !self.privacy_consent_accepted.get_untracked() {
                self.pending_consent_action
                    .set(Some(ConsentPendingAction::StartCompatibility));
                self.show_privacy_consent_modal.set(true);
                return;
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let old = self.mobile_pairing.get_untracked();
            let pairing = if mode == CompatibilityMode::LocalVpn {
                old.clone()
            } else {
                self.bind_rule_feed(old.clone())
            };
            let Some(mut pairing) = pairing else {
                return;
            };
            pairing.mode = mode;
            self.mobile_pairing.set(Some(pairing));
            if !self.persist() {
                if old.is_none() {
                    self.rule_feed.borrow_mut().take();
                }
                self.mobile_pairing.set(old);
                return;
            }
            self.vpn_error.set(None);
            self.compatibility_error.set(None);
            self.publish_compatibility_rules();
            if let Some(prev) = self.last_inspection.get_untracked()
                && let Some(norm) = normalize_domain(&prev.domain)
            {
                self.sync_last_inspection_after_rule_change(&norm);
            }
            #[cfg(any(target_os = "ios", target_os = "android"))]
            self.refresh_compatibility_subscriptions();
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn bind_rule_feed(&self, saved: Option<MobilePairing>) -> Option<MobilePairing> {
        if self.rule_feed.borrow().is_some() {
            return saved;
        }
        let result = (|| -> std::io::Result<MobilePairing> {
            let mut pairing = match saved {
                Some(p) => p,
                None => MobilePairing {
                    port: 0,
                    key: crate::rule_feed::new_key()?,
                    mode: CompatibilityMode::Sharing,
                },
            };
            let (feed, run) = crate::rule_feed::RuleFeed::bind(pairing.port, &pairing.key)?;
            pairing.port = feed.port;
            let mut delivered = feed.delivered.clone();
            let ctrl = self.clone();
            drop(self.spawn_root(async move {
                while delivered.changed().await.is_ok() {
                    ctrl.refresh_compatibility_delivery();
                }
            }));
            *self.rule_feed.borrow_mut() = Some(feed);
            drop(self.spawn_root(run));
            Ok(pairing)
        })();
        match result {
            Ok(pairing) => {
                self.compatibility_error.set(None);
                Some(pairing)
            }
            Err(err) => {
                self.compatibility_status
                    .set(CompatibilityStatus::Unavailable);
                self.compatibility_error.set(Some(format!(
                    "{} ({err})",
                    self.lang_untracked().compat_bind_error()
                )));
                None
            }
        }
    }

    pub(crate) fn restore_compatibility(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        if self.is_mobile()
            && let Some(pairing) = self.mobile_pairing.get_untracked()
            && self.bind_rule_feed(Some(pairing)).is_some()
        {
            self.publish_compatibility_rules();
            #[cfg(any(target_os = "ios", target_os = "android"))]
            self.refresh_compatibility_subscriptions();
        }
    }

    pub(super) fn publish_compatibility_rules(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        {
            use adshield_filter::mihomo::RoutingRules;
            let feeds = self.rule_feed.borrow();
            let Some(feed) = feeds.as_ref() else {
                return;
            };
            let seq = self.rule_feed_generation.get().wrapping_add(1);
            self.rule_feed_generation.set(seq);
            if !self.mobile_pairing.with_untracked(|p| {
                p.as_ref()
                    .is_some_and(|p| p.mode == CompatibilityMode::Sharing)
            }) {
                feed.publish(RoutingRules::default());
                self.compatibility_limited.set(0);
                self.compatibility_status.set(CompatibilityStatus::Waiting);
                return;
            }
            if self
                .subscriptions
                .with_untracked(|rows| rows.iter().any(|r| r.enabled && !r.synced_live))
            {
                // Keep the VPN's last complete revision while a selected list is being restored.
                self.compatibility_status
                    .set(CompatibilityStatus::MissingLists);
                return;
            }
            let engine = self.resolver.engine();
            self.compatibility_status
                .set(CompatibilityStatus::Preparing);
            let ctrl = self.clone();
            drop(self.spawn_root(async move {
                let result =
                    tokio::task::spawn_blocking(move || RoutingRules::from_engine(&engine)).await;
                if ctrl.rule_feed_generation.get() != seq {
                    return;
                }
                match result {
                    Ok(rules) => {
                        if let Some(feed) = ctrl.rule_feed.borrow().as_ref() {
                            ctrl.compatibility_limited.set(rules.limited);
                            feed.publish(rules);
                            ctrl.compatibility_status.set(CompatibilityStatus::Waiting);
                        }
                    }
                    Err(err) => ctrl.compatibility_error.set(Some(err.to_string())),
                }
            }));
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn refresh_compatibility_delivery(&self) {
        if self.compatibility_status.get_untracked() == CompatibilityStatus::Waiting
            && self
                .rule_feed
                .borrow()
                .as_ref()
                .is_some_and(crate::rule_feed::RuleFeed::fetched)
        {
            self.compatibility_status.set(CompatibilityStatus::Fetched);
            #[cfg(target_os = "ios")]
            if !self.ui_visible.get_untracked() {
                host_post(
                    "rules.deliveryWindow",
                    serde_json::json!({"pending": false}),
                );
            }
        }
    }

    pub(super) fn compatibility_visibility_changed(&self, visible: bool) {
        #[cfg(any(target_os = "ios", target_os = "android"))]
        if visible {
            self.refresh_compatibility_subscriptions();
        }
        #[cfg(target_os = "ios")]
        if self.mobile_pairing.with_untracked(Option::is_some) {
            let pending = !visible
                && match self.compatibility_status.get_untracked() {
                    CompatibilityStatus::Preparing => true,
                    CompatibilityStatus::Waiting => self
                        .rule_feed
                        .borrow()
                        .as_ref()
                        .is_some_and(|f| !f.fetched()),
                    _ => false,
                };
            host_post(
                "rules.deliveryWindow",
                serde_json::json!({"pending": pending}),
            );
        }
        #[cfg(not(target_os = "ios"))]
        let _ = visible;
    }

    pub(super) fn forget_compatibility(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.rule_feed_generation
                .set(self.rule_feed_generation.get().wrapping_add(1));
            self.rule_feed.borrow_mut().take();
        }
        self.mobile_pairing.set(None);
        #[cfg(any(target_os = "ios", target_os = "android"))]
        self.last_compat_source_check.set(None);
        #[cfg(target_os = "ios")]
        host_post(
            "rules.deliveryWindow",
            serde_json::json!({"pending": false}),
        );
        self.compatibility_error.set(None);
        self.compatibility_status.set(CompatibilityStatus::Waiting);
        self.compatibility_limited.set(0);
    }

    pub(crate) fn compatibility_port(&self) -> Option<u16> {
        self.mobile_pairing.with(|p| p.as_ref().map(|p| p.port))
    }

    pub(crate) fn compatibility_preview_script(&self) -> Option<String> {
        self.compatibility_preview(adshield_filter::mihomo::profile_script)
    }

    pub(crate) fn compatibility_preview_yaml(&self) -> Option<String> {
        self.compatibility_preview(adshield_filter::mihomo::configuration)
    }

    pub(crate) fn provide_compatibility_script(&self) {
        if let Some(content) = self.compatibility_config(adshield_filter::mihomo::profile_script) {
            if self.platform.is_ios {
                self.share_content(
                    "adshield.js",
                    content,
                    Some("adshield.js"),
                    self.compatibility_error,
                );
            } else {
                self.copy_compatibility_config(content);
            }
        }
    }

    pub(crate) fn copy_mihomo_yaml(&self) {
        if let Some(content) = self.compatibility_config(adshield_filter::mihomo::configuration) {
            self.copy_compatibility_config(content);
        }
    }

    pub(crate) fn is_rule_filtering_active(&self) -> bool {
        self.protection_enabled.get()
            || self.mobile_pairing.with(|p| {
                p.as_ref()
                    .is_some_and(|p| p.mode == CompatibilityMode::Sharing)
            })
    }

    pub(crate) fn is_rule_filtering_active_untracked(&self) -> bool {
        self.protection_enabled.get_untracked()
            || self.mobile_pairing.with_untracked(|p| {
                p.as_ref()
                    .is_some_and(|p| p.mode == CompatibilityMode::Sharing)
            })
    }

    fn compatibility_preview(&self, format: fn(&str) -> String) -> Option<String> {
        let pairing = self.mobile_pairing.get()?;
        Some(format(&compatibility_base_url(&pairing)))
    }

    fn compatibility_config(&self, format: fn(&str) -> String) -> Option<String> {
        let pairing = self.mobile_pairing.get_untracked()?;
        #[cfg(not(target_arch = "wasm32"))]
        if self.rule_feed.borrow().is_none() {
            self.restore_compatibility();
            self.rule_feed.borrow().as_ref()?;
        }
        Some(format(&compatibility_base_url(&pairing)))
    }

    fn copy_compatibility_config(&self, content: String) {
        let write = set_clipboard(content);
        let ctrl = self.clone();
        drop(self.spawn_root(async move {
            let lang = ctrl.lang_untracked();
            match write.await {
                ClipboardWrite::Written => ctrl.show_status_toast(lang.btn_copied()),
                ClipboardWrite::Requested => ctrl.show_status_toast(lang.notice_copy_requested()),
                ClipboardWrite::Failed => ctrl
                    .compatibility_error
                    .set(Some(lang.notice_copy_failed().into())),
            }
        }));
    }
}

fn compatibility_base_url(pairing: &MobilePairing) -> String {
    format!("http://127.0.0.1:{}/{}", pairing.port, pairing.key)
}
