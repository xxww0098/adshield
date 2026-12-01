//! Rule revisions, compilation and publication to the active resolver and desktop control plane.

use super::*;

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

impl AppController {
    pub(super) fn edit_rules(&self, change: impl FnOnce(&mut RuleEdit)) -> bool {
        self.edit_rules_for(self.subscriptions_error, change)
    }

    pub(super) fn edit_rules_for(
        &self,
        errors: Signal<Option<String>>,
        change: impl FnOnce(&mut RuleEdit),
    ) -> bool {
        let mut edit = RuleEdit {
            rows: self.subscriptions.get_untracked(),
            user_rules: self.user_rules.get_untracked(),
            bodies: self.fetched_rules.borrow().clone(),
        };
        change(&mut edit);
        if !self.install_rule_edit(edit, false, errors) {
            return false;
        }
        self.push_vpn_config_sync();
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        self.persist(); // FLM already committed this revision and can replay a refused host save.
        true
    }

    pub(super) fn reset_rules(&self) -> bool {
        self.install_rule_edit(RuleEdit::default(), true, self.subscriptions_error)
    }

    fn install_rule_edit(
        &self,
        edit: RuleEdit,
        reset: bool,
        errors: Signal<Option<String>>,
    ) -> bool {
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
                errors.set(Some(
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
            errors.set(Some(message.clone()));
            self.show_status_toast(message);
            return false;
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        if !reset
            && (self.subscriptions.with_untracked(|prior| {
                persistence::configured_lists(prior) != persistence::configured_lists(&rows)
            }) || self.user_rules.with_untracked(|prior| *prior != user_rules))
            && let Err(err) = self.save_preferences(&rows, user_rules.clone())
        {
            let message = self.lang_untracked().notice_file_write_failed(&err);
            errors.set(Some(message.clone()));
            self.show_status_toast(message);
            return false;
        }
        #[cfg(any(target_os = "android", target_os = "ios"))]
        if !reset && let Some(dir) = persistence::mobile_subscription_cache_dir() {
            persistence::prune_subscription_dir(
                &dir,
                &rows.iter().map(|row| row.id.as_str()).collect(),
            );
        }
        errors.set(None);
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
        self.publish_compatibility_rules();
        self.mark_export_dirty();
        self.refresh_telemetry();
        if !reset {
            self.push_safari_rules_sync(&engine);
        }
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        {
            self.sync_desktop_proxy_rules();
            self.publish_desktop_snapshot();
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
}
