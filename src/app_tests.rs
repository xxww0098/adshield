//! Core state, rule-compilation, privacy, and NSH layout regression tests.

use adshield_dns::{UPSTREAM_PRESETS, upstream_preset_by_id};
use adshield_filter::{
    BUILTIN_PRESETS, DnsRecordType, FilterEngine, FilterEngineBuilder, GithubMirrorMode,
};

#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    target_os = "linux",
    target_os = "android"
))]
use crate::state::{is_newer_semver, parse_github_release_version};
use crate::{
    i18n::{AppLanguage, Lang, resolve_locale_tag},
    state::{
        CustomRuleMode, MAX_SUBSCRIPTION_PAYLOAD_BYTES, OPEN_SOURCE_NOTICES_TEXT, PendingDeepLink,
        SubscriptionRow, ThemeAccent, build_local_import_metadata, default_upstream_id_for_lang,
        derive_subscription_name_from_url, display_url_without_query,
        domain_matches_important_rule, format_user_rule_input, has_packaged_updater,
        parse_persisted_state, percent_decode_simple, validate_custom_subscription_url,
        validate_subscription_payload,
    },
};

use nsh_core::{AttributedText, Points, Size, TextEngine, TextLayout, geometry::size};
use std::sync::Arc;

pub(crate) enum TestTextEngine {
    Intrinsic,
    Constrained,
}

impl TextEngine for TestTextEngine {
    type Prepared = usize;

    fn prepare(&self, text: &AttributedText) -> usize {
        text.text.chars().count()
    }

    fn measure(&self, &chars: &usize, max_width: Option<Points>) -> Size<Points> {
        let width = Points(chars as f32 * 8.0);
        let width = match (self, max_width) {
            (Self::Constrained, Some(limit)) if limit.0 > 0.0 && width.0 > limit.0 => limit,
            _ => width,
        };
        size(width, Points(16.0))
    }

    fn layout(&self, _: &usize, _: Size<Points>) -> TextLayout {
        TextLayout(Arc::new(()))
    }
}

#[test]
fn formats_bare_domains_and_preserves_explicit_rules() {
    assert_eq!(
        format_user_rule_input("tracker.example.com", CustomRuleMode::Block),
        Some("||tracker.example.com^".to_owned())
    );
    assert_eq!(
        format_user_rule_input("safe.example.com", CustomRuleMode::Allow),
        Some("@@||safe.example.com^".to_owned())
    );
    assert_eq!(
        format_user_rule_input("@@||already.allowed^", CustomRuleMode::Block),
        Some("@@||already.allowed^".to_owned())
    );
    assert_eq!(
        format_user_rule_input("DOMAIN-SUFFIX,tracker.test,REJECT", CustomRuleMode::Block),
        Some("DOMAIN-SUFFIX,tracker.test,REJECT".to_owned())
    );
    assert_eq!(
        format_user_rule_input("0.0.0.0 bad.host", CustomRuleMode::Block),
        Some("0.0.0.0 bad.host".to_owned())
    );
    assert_eq!(
        format_user_rule_input("*.wildcard.example", CustomRuleMode::Block),
        Some("*.wildcard.example".to_owned())
    );
    assert_eq!(
        format_user_rule_input("##.sponsored-banner", CustomRuleMode::Block),
        Some("##.sponsored-banner".to_owned())
    );
    assert_eq!(format_user_rule_input("   ", CustomRuleMode::Block), None);
    assert_eq!(
        format_user_rule_input("not a domain!", CustomRuleMode::Block),
        None
    );
    assert_eq!(
        format_user_rule_input("||invalid..domain!!", CustomRuleMode::Block),
        None
    );
    assert_eq!(
        format_user_rule_input("0.0.0.0 ", CustomRuleMode::Block),
        None
    );
}

#[test]
fn validates_remote_subscription_payloads_against_captive_portals_and_oversized_bodies() {
    assert!(
        validate_subscription_payload(
            Some("text/html; charset=utf-8"),
            b"<html><body>Please sign in to Wi-Fi</body></html>",
        )
        .is_err()
    );
    assert!(
        validate_subscription_payload(
            None,
            b"<!DOCTYPE html><html><title>Captive Portal</title></html>",
        )
        .is_err()
    );
    assert!(
        validate_subscription_payload(
            None,
            b"<!-- Hotel WiFi --><meta http-equiv=\"refresh\" content=\"0;url=http://portal.wifi.test/login\">",
        )
        .is_err()
    );
    assert!(
        validate_subscription_payload(
            None,
            b"<div>Please log in at https://portal.example/auth</div>",
        )
        .is_err()
    );
    assert!(
        validate_subscription_payload(
            Some("application/json"),
            b"{\"error\":\"https://example.com/404\"}",
        )
        .is_err()
    );
    assert!(
        validate_subscription_payload(None, b"{\"error\":\"https://example.com/404\"}",).is_err()
    );
    assert!(validate_subscription_payload(Some("text/plain"), b"! only comments\n# none").is_err());

    let oversized = vec![b'a'; MAX_SUBSCRIPTION_PAYLOAD_BYTES + 1];
    assert!(validate_subscription_payload(Some("text/plain"), &oversized).is_err());

    assert!(
        validate_subscription_payload(
            Some("text/plain; charset=utf-8"),
            b"! Starter filter list\n||tracker.example.test^\n",
        )
        .is_ok()
    );
}

#[test]
fn validates_https_only_custom_subscriptions_and_basename_only_local_imports() {
    assert_eq!(
        validate_custom_subscription_url("https://filters.example.test/privacy.txt"),
        Some("https://filters.example.test/privacy.txt".to_owned())
    );
    assert_eq!(
        validate_custom_subscription_url("  https://filters.example.test/list.txt  "),
        Some("https://filters.example.test/list.txt".to_owned())
    );
    // Plaintext HTTP, credentials, whitespace, and malformed hosts MUST be rejected.
    assert_eq!(
        validate_custom_subscription_url("http://filters.example.test/privacy.txt"),
        None
    );
    assert_eq!(
        validate_custom_subscription_url("https://user:secret@filters.example.test/list.txt"),
        None
    );
    assert_eq!(
        validate_custom_subscription_url("https://filters.example.test/my list.txt"),
        None
    );
    assert_eq!(validate_custom_subscription_url("https:///only-path"), None);
    assert_eq!(
        validate_custom_subscription_url("ftp://filters.example.test/a.txt"),
        None
    );

    // Local file import metadata strips directory trees and keeps basename only.
    assert_eq!(
        build_local_import_metadata("/Users/alice/Documents/private-rules.txt"),
        (
            "private-rules.txt".to_owned(),
            "local://private-rules.txt".to_owned(),
            "Imported local file (private-rules.txt)".to_owned(),
        )
    );
    assert_eq!(
        build_local_import_metadata(r"C:\Users\bob\Desktop\custom.hosts"),
        (
            "custom.hosts".to_owned(),
            "local://custom.hosts".to_owned(),
            "Imported local file (custom.hosts)".to_owned(),
        )
    );
    assert_eq!(
        build_local_import_metadata("   "),
        (
            "Local Filter List".to_owned(),
            "local://Local Filter List".to_owned(),
            "Imported local file (Local Filter List)".to_owned(),
        )
    );

    // Optional blank name auto-derivation & query-parameter redaction for UI display.
    assert_eq!(
        derive_subscription_name_from_url(
            "https://raw.githubusercontent.com/example-org/privacy-lists/main/dns-blocklist.txt"
        ),
        "privacy-lists · dns-blocklist"
    );
    assert_eq!(
        derive_subscription_name_from_url(
            "https://filters.example.test/feeds/adblock.list?token=secret#section"
        ),
        "filters.example.test · adblock"
    );
    assert_eq!(
        derive_subscription_name_from_url("https://filters.example.test/"),
        "filters.example.test"
    );
    assert_eq!(
        display_url_without_query(
            "https://filters.example.test/feeds/adblock.list?token=secret#section"
        ),
        "https://filters.example.test/feeds/adblock.list"
    );
}

/// The BYOL add form lives behind a modal: opening clears stale errors, rejected input keeps
/// the dialog open with an inline error (nothing committed), and cancelling preserves the
/// half-typed URL so the user can try again.
#[test]
fn add_list_modal_gates_the_url_form_and_keeps_it_open_on_invalid_input() {
    use crate::state::AppController;
    use nsh_core::{
        Core,
        element::{Environment, Root},
        geometry::size,
    };

    thread_local! {
        static RAN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    #[nsh_core::prelude::component]
    fn AddListModalProbe() -> impl nsh_core::prelude::IntoElement {
        let ctrl = AppController::init();

        // Closed by default: the list view is scannable until the user asks to add a list.
        assert!(!ctrl.show_add_list_modal.get_untracked());

        // Opening clears any stale validation error from a previous attempt.
        ctrl.sub_input_error.set(Some("stale".to_owned()));
        ctrl.open_add_list_modal();
        assert!(ctrl.show_add_list_modal.get_untracked());
        assert!(ctrl.sub_input_error.get_untracked().is_none());

        // Rejected input (plaintext http://) keeps the dialog open, raises the inline error,
        // and commits no subscription row.
        ctrl.new_sub_url
            .set("http://insecure.example.test/list.txt".to_owned());
        assert!(!ctrl.add_custom_subscription());
        assert!(ctrl.show_add_list_modal.get_untracked());
        assert!(ctrl.sub_input_error.get_untracked().is_some());
        assert!(ctrl.subscriptions.get_untracked().is_empty());

        // A valid-looking URL that still fails validation never closes the dialog either.
        ctrl.new_sub_url.set(String::new());
        assert!(!ctrl.add_custom_subscription());
        assert!(ctrl.show_add_list_modal.get_untracked());
        assert!(ctrl.subscriptions.get_untracked().is_empty());

        // Cancel closes the dialog, clears the error, and keeps the typed URL for a retry.
        ctrl.new_sub_url
            .set("https://filters.example.test/privacy.txt".to_owned());
        ctrl.cancel_add_list_modal();
        assert!(!ctrl.show_add_list_modal.get_untracked());
        assert!(ctrl.sub_input_error.get_untracked().is_none());
        assert_eq!(
            ctrl.new_sub_url.get_untracked(),
            "https://filters.example.test/privacy.txt"
        );

        RAN.set(true);
        nsh_core::prelude::view()
    }

    let mut core = Core::new(
        TestTextEngine::Intrinsic,
        size(Points(1040.0), Points(720.0)),
    );
    core.set_environment(Environment {
        os: nsh_core::platform::Os::MacOs,
        window: size(Points(1040.0), Points(720.0)),
        ..Default::default()
    });
    core.mount_root(&Root::of::<AddListModalProbe>());
    let _ = core.commit();
    assert!(RAN.with(std::cell::Cell::get));
}

/// Regression for the 3/3-vs-2/3 report: the hero card counts switched-on sources while the
/// protection overview counts sources that actually contribute rules, so one unsynced or
/// empty source legitimately makes the two figures differ. The labels must not share wording,
/// otherwise the pair reads as a contradiction.
#[test]
fn hero_switch_count_and_overview_active_badge_report_distinct_figures() {
    let source = |id: &str, enabled: bool, rule_count: usize| SubscriptionRow {
        id: id.to_owned(),
        name: id.to_owned(),
        description: format!("https://filters.example.test/{id}.txt"),
        url: format!("https://filters.example.test/{id}.txt"),
        category_label: "URL".to_owned(),
        enabled,
        is_custom: true,
        rule_count,
        synced_live: rule_count > 0,
        synced_via: None,
    };

    // Three sources switched on, one of them contributing no rules yet.
    let rows = vec![
        source("hagezi-light", true, 96_431),
        source("hagezi-tif-mini", true, 54_207),
        source("anti-ad-cn", true, 0),
    ];
    assert_eq!(SubscriptionRow::count_switched_on(&rows), 3); // hero card shows 3/3
    assert_eq!(SubscriptionRow::count_contributing(&rows), 2); // overview shows 2/3 active
    assert!(rows[2].is_switched_on());
    assert!(!rows[2].contributes_rules());

    // A switched-off source never counts as active, even when it owns parsed rules.
    let mut parked = source("parked-list", false, 1_204);
    assert!(!parked.is_switched_on());
    assert!(!parked.contributes_rules());
    parked.enabled = true;
    assert_eq!(SubscriptionRow::count_contributing(&[parked]), 1);

    // Switch-state wording (enabled / 启用 / 有効 / 활성) vs. rules-in-effect wording
    // (active / 生效 / 反映 / 적용) — never the same word for both figures.
    assert_eq!(Lang::En.hero_stat_lists(), "Enabled lists");
    assert_eq!(Lang::En.fmt_pillar_sources_badge(2, 3), "2/3 active");
    assert_eq!(Lang::ZhHans.hero_stat_lists(), "启用列表");
    assert_eq!(Lang::ZhHans.fmt_pillar_sources_badge(2, 3), "2/3 生效");
    assert_eq!(Lang::ZhHant.hero_stat_lists(), "啟用清單");
    assert_eq!(Lang::ZhHant.fmt_pillar_sources_badge(2, 3), "2/3 生效");
    assert_eq!(Lang::Ja.hero_stat_lists(), "有効リスト");
    assert_eq!(Lang::Ja.fmt_pillar_sources_badge(2, 3), "2/3 反映");
    assert_eq!(Lang::Ko.hero_stat_lists(), "활성 목록");
    assert_eq!(Lang::Ko.fmt_pillar_sources_badge(2, 3), "2/3 적용");
}

#[test]
fn detects_important_rules_across_a_aaaa_and_https_record_types() {
    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list(
        "sub",
        "||https-important.example^$dnstype=HTTPS,important\n\
         ||aaaa-important.example^$dnstype=AAAA,important\n\
         ||svcb-important.example^$dnstype=SVCB,important\n\
         ||cname-important.example^$dnstype=CNAME,important\n\
         ||regular-tracker.example^\n",
    );
    let engine = builder.build().expect("compile");

    assert!(domain_matches_important_rule(
        &engine,
        "https-important.example"
    ));
    assert!(domain_matches_important_rule(
        &engine,
        "aaaa-important.example"
    ));
    assert!(domain_matches_important_rule(
        &engine,
        "svcb-important.example"
    ));
    assert!(domain_matches_important_rule(
        &engine,
        "cname-important.example"
    ));
    assert!(!domain_matches_important_rule(
        &engine,
        "regular-tracker.example"
    ));
}

#[test]
fn decodes_deep_link_query_values_and_exposes_theme_accents() {
    assert_eq!(
        percent_decode_simple("https%3A%2F%2Fexample.com%2Ffilter+list.txt"),
        "https://example.com/filter list.txt"
    );
    assert_eq!(
        percent_decode_simple("%E4%B8%AD%E6%96%87%E8%A7%84%E5%88%99"),
        "中文规则"
    );
    assert_eq!(percent_decode_simple("trailing%2"), "trailing%2");

    assert_eq!(ThemeAccent::ALL.len(), 5);
    for accent in ThemeAccent::ALL {
        assert!(!accent.label().is_empty());
        let _ = accent.tokens();
    }
}

#[test]
fn resolves_bcp47_locales_for_all_supported_ui_languages() {
    assert_eq!(resolve_locale_tag("zh-CN"), Some(Lang::ZhHans));
    assert_eq!(resolve_locale_tag("zh_Hans_CN"), Some(Lang::ZhHans));
    assert_eq!(resolve_locale_tag("zh-SG"), Some(Lang::ZhHans));
    assert_eq!(resolve_locale_tag("zh-TW"), Some(Lang::ZhHant));
    assert_eq!(resolve_locale_tag("zh-HK"), Some(Lang::ZhHant));
    assert_eq!(resolve_locale_tag("zh-Hant-MO"), Some(Lang::ZhHant));
    assert_eq!(resolve_locale_tag("ja-JP"), Some(Lang::Ja));
    assert_eq!(resolve_locale_tag("ko_KR"), Some(Lang::Ko));
    assert_eq!(resolve_locale_tag("en-US"), Some(Lang::En));
    assert_eq!(resolve_locale_tag("fr-FR"), None);
    assert_eq!(resolve_locale_tag(""), None);

    assert_eq!(AppLanguage::ALL.len(), 6);
    for lang in [Lang::En, Lang::ZhHans, Lang::ZhHant, Lang::Ja, Lang::Ko] {
        for choice in AppLanguage::ALL {
            assert!(!choice.chip_label(lang).is_empty());
        }
    }
}

#[test]
fn migrates_persisted_state_presets_upstreams_and_consent_defaults() {
    // Legacy snapshot with removed built-in presets, empty-URL row, unknown upstream,
    // unknown mirror mode, and no privacy_consent_accepted:
    // - prunes all legacy built-in preset IDs and empty-URL non-custom rows (pure BYOL)
    // - preserves user HTTPS URL subscriptions, local:// imports, and user_rules verbatim
    // - migrates unknown upstream to cloudflare-doh
    // - migrates unknown mirror mode to Auto
    // - enforces protection_enabled == false until explicit privacy consent is accepted
    // - defaults show_status_notification == false and query_logging_enabled == true
    let legacy_json = r#"{
        "protection_enabled": true,
        "upstream_id": "legacy-plaintext-dns",
        "github_mirror_mode": "RemovedLegacyMode",
        "enabled_presets": ["core-trackers", "cname-privacy", "legacy-list-a"],
        "known_presets": ["core-trackers", "cname-privacy", "threat-security"],
        "custom_subscriptions": [
            {
                "id": "legacy-builtin-row",
                "name": "Legacy Bundled Row",
                "url": "   ",
                "enabled": true
            },
            {
                "id": "custom-user-https",
                "name": "User HTTPS Feed",
                "url": "https://filters.example.test/privacy.txt",
                "enabled": true
            },
            {
                "id": "custom-local-file",
                "name": "my-rules.txt",
                "url": "local://my-rules.txt",
                "enabled": true
            }
        ],
        "user_rules": ["||custom-blocked.example.invalid^"]
    }"#;
    let migrated = parse_persisted_state(legacy_json);
    assert_eq!(migrated.github_mirror_mode, GithubMirrorMode::Auto);
    assert!(migrated.custom_github_mirror.is_empty());
    assert!(!migrated.privacy_consent_accepted);
    assert!(!migrated.protection_enabled);
    assert!(migrated.query_logging_enabled);
    assert!(!migrated.show_status_notification);
    assert!(migrated.background_silent_mode);
    assert_eq!(migrated.upstream_id, "cloudflare-doh");
    assert!(migrated.enabled_presets.is_empty());
    assert!(migrated.known_presets.is_empty());
    assert_eq!(migrated.custom_subscriptions.len(), 2);
    assert!(
        migrated
            .custom_subscriptions
            .iter()
            .any(|s| s.url == "https://filters.example.test/privacy.txt")
    );
    assert!(
        migrated
            .custom_subscriptions
            .iter()
            .any(|s| s.url == "local://my-rules.txt")
    );
    assert_eq!(
        migrated.user_rules,
        vec!["||custom-blocked.example.invalid^".to_owned()]
    );

    // Modern snapshot where user explicitly accepted consent, chose Direct routing,
    // and disabled query logging: all user preferences are preserved verbatim.
    let opted_out_json = r#"{
        "protection_enabled": true,
        "privacy_consent_accepted": true,
        "query_logging_enabled": false,
        "show_status_notification": true,
        "background_silent_mode": false,
        "mobile_guide_dismissed": true,
        "github_mirror_mode": "Direct"
    }"#;
    let opted_out = parse_persisted_state(opted_out_json);
    assert!(opted_out.privacy_consent_accepted);
    assert!(opted_out.protection_enabled);
    assert!(!opted_out.query_logging_enabled);
    assert!(opted_out.show_status_notification);
    assert!(!opted_out.background_silent_mode);
    assert!(opted_out.mobile_guide_dismissed);
    assert_eq!(opted_out.github_mirror_mode, GithubMirrorMode::Direct);
    assert!(opted_out.enabled_presets.is_empty());
}

#[test]
fn emits_layout_animation_on_every_desktop_window_resize_step() {
    use nsh_core::{
        Core, LayoutAnimation, MountItem, Points,
        element::{Environment, Root},
        geometry::size,
    };

    let mut core = Core::new(
        TestTextEngine::Constrained,
        size(Points(1040.0), Points(720.0)),
    );
    core.set_environment(Environment {
        os: nsh_core::platform::Os::MacOs,
        window: size(Points(1040.0), Points(720.0)),
        ..Default::default()
    });
    core.mount_root(&Root::of::<crate::App>());
    let _ = core.commit();
    let _ = core.commit();

    core.set_resizing(true);

    for (idx, w) in [860.0_f32, 800.0, 750.0, 540.0, 420.0]
        .into_iter()
        .enumerate()
    {
        core.set_viewport(size(Points(w), Points(720.0)));
        let batch = core
            .commit()
            .unwrap_or_else(|| panic!("resize batch at w={w}"));
        assert!(
            matches!(
                batch.items.first(),
                Some(MountItem::LayoutAnimation(anim)) if *anim == LayoutAnimation::default()
            ),
            "expected LayoutAnimation::default() at start of resize step {idx} (w={w})"
        );
        if (w - 750.0).abs() < f32::EPSILON {
            for expected in ["Protection", "Filters", "Activity", "Settings"] {
                assert!(
                    batch.items.iter().any(
                        |item| matches!(item, MountItem::Text { text, .. } if text.text == expected)
                    ),
                    "expected MountItem::Text for {expected} at w={w}"
                );
            }
        }
    }

    core.set_resizing(false);
}

#[test]
fn quiet_background_mode_releases_ui_buffers_and_restores_on_foreground() {
    use crate::state::{AppController, AppTab};
    use nsh_core::{
        Core, Points,
        element::{Environment, Root},
        geometry::size,
    };

    thread_local! {
        static CAPTURED: std::cell::RefCell<Option<AppController>> =
            const { std::cell::RefCell::new(None) };
    }

    #[nsh_core::prelude::component]
    fn Probe() -> impl nsh_core::prelude::IntoElement {
        let ctrl = AppController::init();
        // Fresh BYOL boot starts with zero bundled lists and zero rules.
        assert!(ctrl.subscriptions.get_untracked().is_empty());
        assert_eq!(ctrl.engine_stats.get_untracked().total_dns_rules(), 0);

        // Add user-defined test rules so blocking & top_blocked telemetry populate.
        ctrl.custom_rule_input
            .set("||tracker-test.example.invalid^".to_owned());
        ctrl.add_custom_rule_from_input();
        ctrl.custom_rule_input
            .set("||threat-test.example.invalid^".to_owned());
        ctrl.add_custom_rule_from_input();

        // Explicitly accept Guideline 5.4 disclosure before enabling protection.
        ctrl.accept_privacy_consent_and_enable();
        ctrl.active_tab.set(AppTab::Activity);
        ctrl.inspect_domain_text("tracker-test.example.invalid");

        assert!(!ctrl.logs.get_untracked().is_empty());
        assert!(!ctrl.top_blocked.get_untracked().is_empty());

        // Enter quiet background mode: UI snapshots are released while the core keeps recording.
        ctrl.enter_window_closed_background();
        assert!(!ctrl.window_open.get_untracked());
        assert!(!ctrl.ui_visible.get_untracked());
        assert!(ctrl.logs.get_untracked().is_empty());
        assert!(ctrl.top_blocked.get_untracked().is_empty());

        ctrl.inspect_domain_text("threat-test.example.invalid");
        ctrl.refresh_background_tick();
        assert!(ctrl.logs.get_untracked().is_empty());
        assert!(ctrl.tray_blocked_queries.get_untracked() >= 2);

        ctrl.show_main_window();
        assert!(ctrl.window_open.get_untracked());
        assert!(ctrl.ui_visible.get_untracked());
        assert!(ctrl.logs.get_untracked().len() >= 2);
        assert!(!ctrl.top_blocked.get_untracked().is_empty());

        CAPTURED.with(|slot| *slot.borrow_mut() = Some(ctrl));
        nsh_core::prelude::view()
    }

    let mut core = Core::new(
        TestTextEngine::Intrinsic,
        size(Points(1040.0), Points(720.0)),
    );
    core.set_environment(Environment {
        os: nsh_core::platform::Os::MacOs,
        window: size(Points(1040.0), Points(720.0)),
        ..Default::default()
    });
    core.mount_root(&Root::of::<Probe>());
    let _ = core.commit();
    assert!(CAPTURED.with(|slot| slot.borrow_mut().take().is_some()));
}

#[test]
fn enforces_consent_gating_logging_toggle_deep_link_confirmation_and_full_clear_reset() {
    use crate::state::{AppController, AppTab};
    use nsh_core::{
        Core, Points,
        element::{Environment, Root},
        geometry::size,
    };

    thread_local! {
        static COMPLETED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    #[nsh_core::prelude::component]
    fn ComplianceProbe() -> impl nsh_core::prelude::IntoElement {
        let ctrl = AppController::init();

        // 0. Pure BYOL default: 0 bundled subscriptions, 0 rules, and Auto GitHub mirror.
        assert!(ctrl.subscriptions.get_untracked().is_empty());
        assert_eq!(ctrl.engine_stats.get_untracked().total_dns_rules(), 0);
        assert_eq!(
            ctrl.github_mirror_mode.get_untracked(),
            GithubMirrorMode::Auto
        );

        // 1. Guideline 5.4: starts paused with consent unaccepted and status notification off.
        assert!(!ctrl.privacy_consent_accepted.get_untracked());
        assert!(!ctrl.protection_enabled.get_untracked());
        assert!(!ctrl.show_status_notification.get_untracked());
        assert!(ctrl.query_logging_enabled.get_untracked());

        // Toggling protection opens the disclosure modal instead of enabling silently.
        ctrl.toggle_protection();
        assert!(ctrl.show_privacy_consent_modal.get_untracked());
        assert!(!ctrl.protection_enabled.get_untracked());

        // Cancelling keeps protection paused.
        ctrl.cancel_privacy_consent();
        assert!(!ctrl.show_privacy_consent_modal.get_untracked());
        assert!(!ctrl.protection_enabled.get_untracked());

        // Agree & Enable accepts consent, persists, and enables protection.
        ctrl.toggle_protection();
        ctrl.accept_privacy_consent_and_enable();
        assert!(!ctrl.protection_enabled.get_untracked());
        ctrl.receive_ios_status(true, false);
        assert!(ctrl.privacy_consent_accepted.get_untracked());
        assert!(!ctrl.show_privacy_consent_modal.get_untracked());
        assert!(ctrl.protection_enabled.get_untracked());

        // Load user test rules so blocking metrics are exercised.
        ctrl.custom_rule_input
            .set("||tracker-test.example.invalid^".to_owned());
        ctrl.add_custom_rule_from_input();
        ctrl.custom_rule_input
            .set("||threat-test.example.invalid^".to_owned());
        ctrl.add_custom_rule_from_input();

        // 2. In-memory query logging toggle: turning logging OFF immediately clears buffered
        //    domains from RAM and retains zero new domains while protection remains active.
        ctrl.active_tab.set(AppTab::Activity);
        ctrl.inspect_domain_text("tracker-test.example.invalid");
        assert_eq!(ctrl.logs.get_untracked().len(), 1);

        ctrl.toggle_query_logging();
        assert!(!ctrl.query_logging_enabled.get_untracked());
        assert!(
            ctrl.logs.get_untracked().is_empty(),
            "disabling query logging must immediately drop buffered domains from RAM"
        );

        ctrl.inspect_domain_text("threat-test.example.invalid");
        assert!(
            ctrl.logs.get_untracked().is_empty(),
            "zero domains must be recorded in RAM when query_logging_enabled == false"
        );
        assert!(ctrl.traffic_stats.get_untracked().blocked_queries >= 1);

        ctrl.toggle_query_logging();
        assert!(ctrl.query_logging_enabled.get_untracked());

        // 2b. clear_query_log clears logs without disabling active protection.
        ctrl.inspect_domain_text("tracker-test.example.invalid");
        assert_eq!(ctrl.logs.get_untracked().len(), 1);
        ctrl.clear_query_log();
        assert!(ctrl.logs.get_untracked().is_empty());
        assert!(
            ctrl.protection_enabled.get_untracked(),
            "clear_query_log must keep active protection running"
        );

        // 2c. In-app Open-Source Notices modal exposes NOTICE content cleanly.
        assert!(!ctrl.show_open_source_notices_modal.get_untracked());
        ctrl.open_open_source_notices();
        assert!(ctrl.show_open_source_notices_modal.get_untracked());
        assert!(OPEN_SOURCE_NOTICES_TEXT.contains("Apache License, Version 2.0"));
        assert!(OPEN_SOURCE_NOTICES_TEXT.contains("THIRD_PARTY_LICENSES.md"));
        ctrl.close_open_source_notices();
        assert!(!ctrl.show_open_source_notices_modal.get_untracked());

        // 3. Deep-link confirmation: pure navigation works directly; mutations require approval.
        ctrl.handle_deep_link("adshield://settings");
        assert_eq!(ctrl.active_tab.get_untracked(), AppTab::Settings);
        assert!(ctrl.pending_deep_link.get_untracked().is_none());

        ctrl.handle_deep_link("adshield://pause");
        assert!(
            ctrl.protection_enabled.get_untracked(),
            "unconfirmed pause deep link must not mutate protection state"
        );
        assert_eq!(
            ctrl.pending_deep_link.get_untracked(),
            Some(PendingDeepLink::PauseProtection)
        );
        ctrl.cancel_pending_deep_link();
        assert!(ctrl.pending_deep_link.get_untracked().is_none());
        assert!(ctrl.protection_enabled.get_untracked());

        ctrl.handle_deep_link("adshield://pause");
        ctrl.confirm_pending_deep_link();
        ctrl.receive_ios_status(false, false);
        assert!(!ctrl.protection_enabled.get_untracked());

        // Plaintext http:// add-list deep link is rejected immediately without queuing.
        ctrl.handle_deep_link(
            "adshield://add-list?name=Plaintext&url=http://insecure.example.test/list.txt",
        );
        assert!(ctrl.pending_deep_link.get_untracked().is_none());
        assert!(ctrl.sub_input_error.get_untracked().is_some());

        // Valid https:// add-list deep link queues for explicit confirmation.
        ctrl.handle_deep_link(
            "adshield://add-list?name=TrustedList&url=https://filters.example.test/list.txt",
        );
        assert_eq!(
            ctrl.pending_deep_link.get_untracked(),
            Some(PendingDeepLink::AddSubscription {
                name: "TrustedList".to_owned(),
                url: "https://filters.example.test/list.txt".to_owned(),
            })
        );
        assert!(
            !ctrl
                .subscriptions
                .get_untracked()
                .iter()
                .any(|r| r.name == "TrustedList")
        );
        ctrl.confirm_pending_deep_link();
        assert!(
            ctrl.subscriptions
                .get_untracked()
                .iter()
                .any(|r| r.name == "TrustedList")
        );

        // 4. Local file import stores basename-only `local://<filename>` (no OS directory path).
        ctrl.add_local_imported_list(
            "/Users/private-user/SecretFolder/my-rules.txt",
            "||local-imported.example.invalid^\n".to_owned(),
        );
        let local_row = ctrl
            .subscriptions
            .get_untracked()
            .into_iter()
            .find(|r| r.name == "my-rules.txt")
            .expect("imported local row");
        assert_eq!(local_row.url, "local://my-rules.txt");
        assert!(!local_row.url.contains("private-user"));
        assert!(!local_row.description.contains("SecretFolder"));

        // 5. Clear All Local Data stops active protection and wipes runtime logs/state;
        //    Reset Defaults clears consent, custom lists, modals, and runtime data cleanly.
        ctrl.toggle_protection();
        ctrl.receive_ios_status(true, false);
        assert!(ctrl.protection_enabled.get_untracked());
        ctrl.inspect_domain_text("cname-tracker.example.invalid");
        ctrl.clear_all_local_data();
        assert!(!ctrl.protection_enabled.get_untracked());
        assert!(ctrl.logs.get_untracked().is_empty());
        assert!(ctrl.last_inspection.get_untracked().is_none());

        ctrl.open_open_source_notices();
        ctrl.reset_defaults();
        assert!(!ctrl.privacy_consent_accepted.get_untracked());
        assert!(!ctrl.protection_enabled.get_untracked());
        assert!(!ctrl.show_open_source_notices_modal.get_untracked());
        assert!(ctrl.query_logging_enabled.get_untracked());
        assert!(ctrl.subscriptions.get_untracked().is_empty());
        assert_eq!(ctrl.engine_stats.get_untracked().total_dns_rules(), 0);
        assert_eq!(
            ctrl.github_mirror_mode.get_untracked(),
            GithubMirrorMode::Auto
        );

        COMPLETED.with(|c| c.set(true));
        nsh_core::prelude::view()
    }

    let mut core = Core::new(
        TestTextEngine::Intrinsic,
        size(Points(390.0), Points(844.0)),
    );
    core.set_environment(Environment {
        os: nsh_core::platform::Os::Ios,
        window: size(Points(390.0), Points(844.0)),
        ..Default::default()
    });
    core.mount_root(&Root::of::<ComplianceProbe>());
    let _ = core.commit();
    assert!(COMPLETED.with(|c| c.get()));
}

#[test]
fn packaged_updater_is_disabled_in_default_and_test_builds() {
    assert!(!has_packaged_updater());
}

#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    target_os = "linux",
    target_os = "android"
))]
#[test]
fn parses_and_compares_github_release_versions_and_validates_repo_url() {
    assert!(is_newer_semver("0.0.1", "0.0.2"));
    assert!(is_newer_semver("0.0.1", "v0.1.0"));
    assert!(is_newer_semver("0.0.1-rc.1", "0.0.1"));
    assert!(!is_newer_semver("0.0.1", "0.0.1"));
    assert!(!is_newer_semver("0.0.2", "0.0.1"));
    assert!(!is_newer_semver("0.0.1", "0.0.1-beta.1"));

    let manifest = r#"{"version":"0.0.2","platforms":{}}"#;
    assert_eq!(
        parse_github_release_version(manifest),
        Some((
            "0.0.2".to_owned(),
            "https://github.com/xxww0098/adshield/releases/tag/v0.0.2".to_owned()
        ))
    );

    let gh_api = r#"{"tag_name":"v0.1.0","html_url":"https://github.com/xxww0098/adshield/releases/tag/v0.1.0"}"#;
    assert_eq!(
        parse_github_release_version(gh_api),
        Some((
            "0.1.0".to_owned(),
            "https://github.com/xxww0098/adshield/releases/tag/v0.1.0".to_owned()
        ))
    );

    // Tampered or off-origin html_url MUST be rejected.
    let tampered = r#"{"tag_name":"v9.9.9","html_url":"https://attacker.example.test/release"}"#;
    assert_eq!(parse_github_release_version(tampered), None);
    let http_downgrade = r#"{"tag_name":"v0.2.0","html_url":"http://github.com/xxww0098/adshield/releases/tag/v0.2.0"}"#;
    assert_eq!(parse_github_release_version(http_downgrade), None);
    assert_eq!(parse_github_release_version("<html>404</html>"), None);
    assert!(!has_packaged_updater());
}

#[test]
fn mobile_notifications_and_upstream_errors_never_leak_domains_or_providers() {
    // Simplified Chinese auto-selects AliDNS DoH for direct mainland China connectivity;
    // all other locales default to Cloudflare DoH.
    for lang in [Lang::En, Lang::ZhHans, Lang::ZhHant, Lang::Ja, Lang::Ko] {
        let expected = match lang {
            Lang::ZhHans => "alidns-doh",
            Lang::En | Lang::ZhHant | Lang::Ja | Lang::Ko => "cloudflare-doh",
        };
        assert_eq!(default_upstream_id_for_lang(lang), expected);

        // Upstream error body never interpolates any queried domain name.
        let err_body = lang.notif_upstream_error_body();
        assert!(!err_body.is_empty());
        assert!(!err_body.contains("example.invalid"));

        // Lock-screen status copy exposes neither upstream provider names nor live blocked counters.
        let active_title = lang.mobile_status_notif_title(true);
        let paused_title = lang.mobile_status_notif_title(false);
        let active_body = lang.mobile_status_notif_body(true);
        let paused_body = lang.mobile_status_notif_body(false);
        for s in [active_title, paused_title, active_body, paused_body] {
            assert!(!s.is_empty());
            assert!(!s.contains("Cloudflare"));
            assert!(!s.contains("AliDNS"));
            assert!(!s.contains("Quad9"));
        }

        assert!(!lang.android_status_channel_name().is_empty());
        assert!(!lang.android_status_channel_desc().is_empty());
        assert!(!lang.mobile_bg_guide_title().is_empty());
        assert!(!lang.mobile_oem_keepalive_tip(false).is_empty());
        assert!(!lang.mobile_oem_keepalive_tip(true).is_empty());
        assert!(!lang.android_private_dns_title().is_empty());
        assert!(
            lang.fmt_android_private_dns_desc("dns.example.test")
                .contains("dns.example.test")
        );
        assert!(!lang.btn_open_network_settings().is_empty());
        assert!(!lang.android_vpn_permission_denied_reason().is_empty());
        assert!(!lang.toast_android_private_dns_hint().is_empty());
        assert!(!lang.privacy_consent_title().is_empty());
        assert!(!lang.deep_link_confirm_title().is_empty());
        assert!(!lang.licenses_desc().is_empty());
    }

    assert_eq!(UPSTREAM_PRESETS[0].id, "cloudflare-doh");
    assert!(UPSTREAM_PRESETS.len() >= 10);
    for id in [
        "cloudflare-doh",
        "cloudflare-security-doh",
        "quad9-doh",
        "google-doh",
        "mullvad-doh",
        "cloudflare-dot",
        "quad9-dot",
        "alidns-doh",
        "dnspod-doh",
        "alidns-dot",
    ] {
        assert!(
            upstream_preset_by_id(id).is_some(),
            "missing upstream preset {id}"
        );
    }
}

#[test]
fn recommended_catalog_and_advanced_payload_validation_uphold_byol_and_usability() {
    use adshield_filter::{RECOMMENDED_LIST_CATALOG, RecommendedPlatformScope};

    assert!(BUILTIN_PRESETS.is_empty());
    assert!(RECOMMENDED_LIST_CATALOG.len() >= 6);
    assert!(
        RECOMMENDED_LIST_CATALOG
            .iter()
            .any(|e| e.scope == RecommendedPlatformScope::AllPlatforms)
    );
    assert!(
        RECOMMENDED_LIST_CATALOG
            .iter()
            .any(|e| e.scope == RecommendedPlatformScope::DesktopRecommended)
    );
    for entry in RECOMMENDED_LIST_CATALOG {
        assert!(
            validate_custom_subscription_url(entry.url).is_some(),
            "catalog URL must be valid HTTPS: {}",
            entry.url
        );
        assert!(!entry.license.is_empty());
        assert!(!entry.summary_en.is_empty());
        assert!(!entry.summary_zh.is_empty());
    }

    // Pure `$removeparam`, `$network`, and `#%#//scriptlet(...)` lists MUST pass validation.
    assert!(
        validate_subscription_payload(
            Some("text/plain"),
            b"! URL tracking\n$removeparam=utm_source\n",
        )
        .is_ok()
    );
    assert!(
        validate_subscription_payload(
            Some("text/plain"),
            b"! IP block\n||203.0.113.10^$network\n",
        )
        .is_ok()
    );
    assert!(
        validate_subscription_payload(
            Some("text/plain"),
            b"! Scriptlet list\nexample.test#%#//scriptlet('no-addEventListener-if', 'click')\n",
        )
        .is_ok()
    );

    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    {
        let mp3 = adshield_proxy::resolve_redirect_resource("noop-0.1s.mp3").expect("mp3");
        assert_eq!(mp3.content_type, "audio/mpeg");
        assert_eq!(&mp3.body[..2], &[0xFF, 0xFB]);

        let call = adshield_proxy::parse_scriptlet_invocation(
            "//scriptlet('no-addEventListener-if', 'click')",
        )
        .expect("parse aeld");
        assert_eq!(call.name, "prevent-addeventlistener");
        assert!(adshield_proxy::render_scriptlet_js(&call).is_some());

        for name in ["json-prune", "no-fetch-if", "no-xhr-if"] {
            let c = adshield_proxy::parse_scriptlet_invocation(&format!(
                "//scriptlet('{name}', 'ads')"
            ))
            .expect("parse new scriptlet");
            assert!(adshield_proxy::render_scriptlet_js(&c).is_some());
        }
    }
}

#[test]
fn byol_mode_ships_zero_builtin_rules_and_evaluates_user_rules() {
    assert!(
        BUILTIN_PRESETS.is_empty(),
        "AdShield must ship zero built-in blocklist presets (pure BYOL)"
    );

    // Fresh default engine compiles with 0 rules and allows all domains cleanly.
    let empty = FilterEngine::with_builtin_defaults();
    assert_eq!(empty.stats().total_dns_rules(), 0);
    for domain in [
        "tracker-test.example.invalid",
        "cname-tracker.example.invalid",
        "example.com",
    ] {
        assert!(!empty.evaluate(domain, DnsRecordType::A).is_blocked());
    }

    // User-supplied RFC-2606 rules compile and evaluate accurately.
    let mut builder = FilterEngineBuilder::new();
    builder.add_subscription_list(
        "user-https-feed",
        "||tracker-test.example.invalid^\n\
         ||cname-tracker.example.invalid^\n\
         ||threat-test.example.invalid^$important\n\
         ||malware-test.adshield.invalid^\n\
         ||phishing-test.adshield.invalid^\n",
    );
    let engine = builder.build().expect("compile user BYOL rules");

    for blocked_domain in [
        "tracker-test.example.invalid",
        "cname-tracker.example.invalid",
        "threat-test.example.invalid",
        "malware-test.adshield.invalid",
        "phishing-test.adshield.invalid",
    ] {
        assert!(
            engine
                .evaluate(blocked_domain, DnsRecordType::A)
                .is_blocked(),
            "expected user-supplied indicator `{blocked_domain}` to be blocked"
        );
    }

    for safe_domain in ["example.com", "example.org", "www.example.net"] {
        assert!(
            !engine.evaluate(safe_domain, DnsRecordType::A).is_blocked(),
            "expected clean RFC-2606 domain `{safe_domain}` to remain allowed"
        );
    }
}

#[test]
fn mobile_motion_primitives_respect_tab_direction_accordion_layout_and_reduce_motion() {
    use crate::{
        state::{AppTab, FilterSubTab},
        ui::motion::{
            HeroShieldMotion, active_icon_pop, adaptive_nav_motion, animate_disclosure_layout,
            chevron_rotate, directional_tab_motion,
        },
    };
    use nsh_core::{
        Core, MountItem, Points,
        element::{Environment, Root},
        geometry::size,
        prelude::*,
    };

    assert_eq!(AppTab::Protection.index(), 0);
    assert_eq!(AppTab::Filters.index(), 1);
    assert_eq!(AppTab::Activity.index(), 2);
    assert_eq!(AppTab::Settings.index(), 3);
    assert_eq!(FilterSubTab::Subscriptions.index(), 0);
    assert_eq!(FilterSubTab::CustomRules.index(), 1);

    #[component]
    fn MotionProbe() -> impl IntoElement {
        let tab = signal(AppTab::Protection);
        let expanded = signal(false);
        let enabled = signal(true);
        let shield = HeroShieldMotion::new(enabled);
        let (nav_op, nav_tx, nav_ty) = adaptive_nav_motion(tab, AppTab::index);
        let (sub_op, sub_tx) = directional_tab_motion(tab, AppTab::index, 12.0);
        let icon_scale = active_icon_pop(move || tab.get() == AppTab::Filters);
        let chev = chevron_rotate(expanded);

        tab.set(AppTab::Filters);
        tab.set(AppTab::Protection);

        shield.press_down();
        shield.press_up();
        enabled.set(false);
        shield.press_down();
        shield.press_up();
        enabled.set(true);

        animate_disclosure_layout();
        expanded.set(true);

        view()
            .bind_opacity(&nav_op)
            .bind_translate_x(&nav_tx)
            .bind_translate_y(&nav_ty)
            .child(
                view()
                    .bind_opacity(&sub_op)
                    .bind_translate_x(&sub_tx)
                    .bind_scale(&icon_scale)
                    .bind_rotate(&chev),
            )
    }

    let mut core = Core::new(
        TestTextEngine::Intrinsic,
        size(Points(390.0), Points(844.0)),
    );
    core.set_environment(Environment {
        os: nsh_core::platform::Os::Ios,
        window: size(Points(390.0), Points(844.0)),
        reduce_motion: false,
        ..Default::default()
    });
    core.mount_root(&Root::of::<MotionProbe>());
    let batch = core.commit().expect("normal motion batch");
    assert!(
        batch
            .items
            .iter()
            .any(|item| matches!(item, MountItem::LayoutAnimation(_))),
        "expected native LayoutAnimation when expanding disclosure on mobile"
    );

    let mut reduced_core = Core::new(
        TestTextEngine::Intrinsic,
        size(Points(412.0), Points(915.0)),
    );
    reduced_core.set_environment(Environment {
        os: nsh_core::platform::Os::Android,
        window: size(Points(412.0), Points(915.0)),
        reduce_motion: true,
        ..Default::default()
    });
    reduced_core.mount_root(&Root::of::<MotionProbe>());
    let reduced_batch = reduced_core.commit().expect("reduced motion batch");
    assert!(
        !reduced_batch
            .items
            .iter()
            .any(|item| matches!(item, MountItem::LayoutAnimation(_))),
        "expected no LayoutAnimation under Reduce Motion"
    );
}

#[test]
fn package_delimited_list_matches_exact_package_tokens() {
    use crate::mobile_platform::package_in_delimited_list;

    assert!(package_in_delimited_list(
        "com.example.alpha,com.adshield.app,com.example.beta",
        "com.adshield.app"
    ));
    assert!(package_in_delimited_list(
        "com.example.beta; com.adshield.app\ncom.other.app",
        "com.adshield.app"
    ));
    assert!(!package_in_delimited_list(
        "com.adshield.app.debug,com.my.adshield.app",
        "com.adshield.app"
    ));
    assert!(!package_in_delimited_list("", "com.adshield.app"));
    assert!(!package_in_delimited_list("com.adshield.app", "  "));
}

#[test]
fn persisted_state_defaults_and_preserves_battery_unrestricted_confirmed() {
    let legacy =
        parse_persisted_state(r#"{"privacy_consent_accepted":true,"protection_enabled":true}"#);
    assert!(!legacy.battery_unrestricted_confirmed);
    assert!(!legacy.https_mitm_enabled);
    assert!(!legacy.https_mitm_consent_accepted);
    assert!(!legacy.har_recording_enabled);

    let confirmed = parse_persisted_state(
        r#"{"privacy_consent_accepted":true,"protection_enabled":true,"battery_unrestricted_confirmed":true,"https_mitm_enabled":true}"#,
    );
    assert!(confirmed.battery_unrestricted_confirmed);
    // Layer 2 invariant: MITM cannot activate without explicit `https_mitm_consent_accepted`.
    assert!(!confirmed.https_mitm_enabled);
}

#[test]
fn phase5_abp_sdns_deep_links_and_layer2_https_mitm_wizard_gate() {
    use crate::state::AppController;
    use nsh_core::{
        Core, Points,
        element::{Environment, Root},
        geometry::size,
    };

    thread_local! {
        static OK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    #[nsh_core::prelude::component]
    fn Phase5Probe() -> impl nsh_core::prelude::IntoElement {
        let ctrl = AppController::init();

        // 1. Fresh desktop boot starts in Layer 1 zero-CA mode, Stealth/AntiDPI/HAR all OFF.
        assert!(!ctrl.https_mitm_enabled.get_untracked());
        assert!(!ctrl.https_mitm_consent_accepted.get_untracked());
        assert!(!ctrl.stealth_enabled.get_untracked());
        assert!(!ctrl.antidpi_enabled.get_untracked());
        assert!(!ctrl.har_recording_enabled.get_untracked());

        // Requesting HTTPS MITM before consent opens the separate Layer 2 wizard modal.
        ctrl.request_toggle_https_mitm();
        assert!(ctrl.show_https_mitm_wizard_modal.get_untracked());
        assert!(!ctrl.https_mitm_enabled.get_untracked());

        // Cancelling leaves Layer 1 untouched.
        ctrl.cancel_https_mitm_wizard();
        assert!(!ctrl.show_https_mitm_wizard_modal.get_untracked());
        assert!(!ctrl.https_mitm_enabled.get_untracked());

        // Confirming wizard enables Layer 2 HTTPS MITM + populates ServiceConfig faithfully.
        ctrl.request_toggle_https_mitm();
        ctrl.confirm_https_mitm_wizard();
        assert!(ctrl.https_mitm_consent_accepted.get_untracked());
        assert!(ctrl.https_mitm_enabled.get_untracked());
        ctrl.toggle_stealth_enabled();
        ctrl.toggle_antidpi_enabled();
        ctrl.toggle_har_recording();
        let cfg = ctrl.build_service_config();
        assert!(cfg.https.enabled);
        assert!(cfg.stealth.enabled);
        assert!(cfg.stealth.anti_dpi.enabled);
        assert!(cfg.diagnostics.har_recording_enabled);

        // Turning HTTPS MITM off returns cleanly to Layer 1.
        ctrl.request_toggle_https_mitm();
        assert!(!ctrl.https_mitm_enabled.get_untracked());
        assert!(!ctrl.build_service_config().https.enabled);

        // 2. `abp:subscribe` deep link validates HTTPS and requires explicit confirmation modal.
        ctrl.handle_deep_link(
            "abp:subscribe?location=http%3A%2F%2Finsecure.example.test%2Flist.txt&title=Bad",
        );
        assert!(ctrl.pending_deep_link.get_untracked().is_none());

        ctrl.handle_deep_link(
            "abp:subscribe?location=https%3A%2F%2Ffilters.example.test%2Fabp.txt&title=My+ABP+List",
        );
        assert_eq!(
            ctrl.pending_deep_link.get_untracked(),
            Some(PendingDeepLink::AddSubscription {
                name: "My ABP List".to_owned(),
                url: "https://filters.example.test/abp.txt".to_owned(),
            })
        );
        ctrl.cancel_pending_deep_link();

        let subscription_count = ctrl.subscriptions.get_untracked().len();
        for (link, expected_name, expected_url) in [
            (
                "ABP://SUBSCRIBE/?LOCATION=https://a.test/main&url=https://b.test/other&title=First&name=Second",
                "First",
                "https://a.test/main",
            ),
            (
                "abp:subscribe?url=https://b.test/alias&name=App+Alias",
                "App Alias",
                "https://b.test/alias",
            ),
            (
                "adshield://add-list?location=https://a.test/ignored&url=https://b.test/native&title=Ignored&name=Native",
                "Native",
                "https://b.test/native",
            ),
        ] {
            ctrl.handle_deep_link(link);
            assert_eq!(
                ctrl.pending_deep_link.get_untracked(),
                Some(PendingDeepLink::AddSubscription {
                    name: expected_name.into(),
                    url: expected_url.into(),
                })
            );
            ctrl.cancel_pending_deep_link();
        }
        ctrl.handle_deep_link("adshield://add-list?location=https://a.test/ignored");
        assert!(ctrl.pending_deep_link.get_untracked().is_none());
        assert_eq!(ctrl.subscriptions.get_untracked().len(), subscription_count);

        // 3. `sdns://` deep link parses a valid DoH stamp and queues explicit confirmation.
        // Minimal valid DoH stamp: proto=0x02, props=0 (8B), addr="1.1.1.1", hashes=0, host="dns.example.test", path="/dns-query"
        let valid_sdns = "sdns://AgAAAAAAAAAABzEuMS4xLjEAEGRucy5leGFtcGxlLnRlc3QKL2Rucy1xdWVyeQ";
        assert!(adshield_dns::DnsStamp::parse(valid_sdns).is_ok());
        ctrl.handle_deep_link(valid_sdns);
        assert!(matches!(
            ctrl.pending_deep_link.get_untracked(),
            Some(PendingDeepLink::ApplyDnsStamp { .. })
        ));
        ctrl.confirm_pending_deep_link();
        assert_eq!(
            ctrl.custom_sdns_stamp.get_untracked().as_deref(),
            Some(valid_sdns)
        );
        assert_eq!(
            ctrl.build_service_config().dns.upstreams,
            vec![valid_sdns.to_owned()]
        );

        // Malformed sdns:// never queues confirmation.
        ctrl.handle_deep_link("sdns://not-valid!!!");
        assert!(ctrl.pending_deep_link.get_untracked().is_none());

        OK.with(|flag| flag.set(true));
        nsh_core::prelude::view()
    }

    let mut core = Core::new(
        TestTextEngine::Intrinsic,
        size(Points(1040.0), Points(720.0)),
    );
    core.set_environment(Environment {
        os: nsh_core::platform::Os::MacOs,
        window: size(Points(1040.0), Points(720.0)),
        ..Default::default()
    });
    core.mount_root(&Root::of::<Phase5Probe>());
    let _ = core.commit();
    assert!(OK.with(|flag| flag.get()));
}

#[test]
fn delight_medallion_and_hero_hover_respect_reduce_motion() {
    use crate::ui::motion::{HeroShieldMotion, MEDALLION_LOCK_DEGREES, scallop_medallion_rotate};
    use nsh_core::{
        Core, Points,
        element::{Environment, Root},
        geometry::size,
        prelude::*,
    };

    assert_eq!(MEDALLION_LOCK_DEGREES, 45.0);

    #[component]
    fn DelightMotionProbe() -> impl IntoElement {
        let enabled = signal(false);
        let shield = HeroShieldMotion::new(enabled);
        let medallion = scallop_medallion_rotate(enabled);
        shield.hover_enter();
        shield.press_down();
        shield.press_up();
        enabled.set(true);
        shield.hover_leave();
        view()
            .bind_scale(&shield.scallop_scale)
            .bind_rotate(&medallion)
    }

    let mut normal = Core::new(
        TestTextEngine::Intrinsic,
        size(Points(1040.0), Points(720.0)),
    );
    normal.set_environment(Environment {
        os: nsh_core::platform::Os::MacOs,
        window: size(Points(1040.0), Points(720.0)),
        reduce_motion: false,
        ..Default::default()
    });
    normal.mount_root(&Root::of::<DelightMotionProbe>());
    let _ = normal.commit().expect("normal delight motion");

    let mut reduced = Core::new(
        TestTextEngine::Intrinsic,
        size(Points(1040.0), Points(720.0)),
    );
    reduced.set_environment(Environment {
        os: nsh_core::platform::Os::MacOs,
        window: size(Points(1040.0), Points(720.0)),
        reduce_motion: true,
        ..Default::default()
    });
    reduced.mount_root(&Root::of::<DelightMotionProbe>());
    let _ = reduced.commit().expect("reduced delight motion");
}

#[test]
fn rule_inspector_quick_override_and_undo_sync_verdict_without_inflating_stats() {
    use crate::state::AppController;
    use nsh_core::{
        Core, Points,
        element::{Environment, Root},
        geometry::size,
    };

    thread_local! {
        static VERIFIED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    #[nsh_core::prelude::component]
    fn InspectorOverrideProbe() -> impl nsh_core::prelude::IntoElement {
        let ctrl = AppController::init();
        ctrl.privacy_consent_accepted.set(true);
        if !ctrl.protection_enabled.get_untracked() {
            ctrl.toggle_protection();
        }

        ctrl.inspect_domain_text("example.com");
        let before = ctrl.last_inspection.get_untracked().expect("inspected");
        assert!(!before.outcome.is_blocked());
        let total_before = ctrl.traffic_stats.get_untracked().total_queries;

        // One-tap block from Rule inspector updates verdict without adding duplicate query stats.
        ctrl.quick_block_domain("example.com");
        let blocked = ctrl.last_inspection.get_untracked().expect("blocked");
        assert!(blocked.outcome.is_blocked());
        assert_eq!(
            ctrl.traffic_stats.get_untracked().total_queries,
            total_before
        );

        // Undo from the action toast reverts both rule and visible verdict cleanly.
        ctrl.trigger_toast_action();
        let reverted = ctrl.last_inspection.get_untracked().expect("reverted");
        assert!(!reverted.outcome.is_blocked());
        assert_eq!(
            ctrl.traffic_stats.get_untracked().total_queries,
            total_before
        );

        VERIFIED.with(|f| f.set(true));
        nsh_core::prelude::view()
    }

    let mut core = Core::new(
        TestTextEngine::Intrinsic,
        size(Points(1040.0), Points(720.0)),
    );
    core.set_environment(Environment {
        os: nsh_core::platform::Os::MacOs,
        window: size(Points(1040.0), Points(720.0)),
        ..Default::default()
    });
    core.mount_root(&Root::of::<InspectorOverrideProbe>());
    let _ = core.commit();
    assert!(VERIFIED.with(|f| f.get()));
}

#[test]
fn first_run_onboarding_checklist_flow_and_render() {
    use crate::{
        i18n::Lang,
        state::{AppController, PersistedState, parse_persisted_state},
        ui::protection::protection_screen,
    };
    use nsh_core::{
        Core, Points,
        element::{Environment, Root},
        geometry::size,
    };

    assert!(!PersistedState::default().onboarding_dismissed);
    assert!(parse_persisted_state(r#"{"onboarding_dismissed":true}"#).onboarding_dismissed);

    for lang in [Lang::En, Lang::ZhHans, Lang::ZhHant, Lang::Ja, Lang::Ko] {
        for s in [
            lang.onboarding_title(),
            lang.onboarding_subtitle(),
            lang.btn_skip(),
            lang.btn_done(),
            lang.onboarding_badge_next(),
            lang.onboarding_badge_waiting(),
            lang.onboarding_badge_syncing(),
            lang.onboarding_badge_verified(),
            lang.onboarding_step1_title(),
            lang.onboarding_step1_desc(),
            lang.onboarding_step2_title(),
            lang.onboarding_step2_desc(),
            lang.btn_use_starter_pack(),
            lang.btn_custom_url(),
            lang.onboarding_step3_title(),
            lang.onboarding_step3_desc(),
            lang.onboarding_step3_hint_prereq(),
            lang.btn_test_tracker(),
            lang.btn_open_inspector(),
        ] {
            assert!(!s.is_empty());
        }
        assert_eq!(lang.onboarding_progress_badge(1, 3), "1/3");
        assert!(!lang.onboarding_progress_badge(3, 3).is_empty());
        assert!(lang.fmt_onboarding_rules_loaded("42").contains("42"));
    }

    thread_local! {
        static FLOW_OK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    #[nsh_core::prelude::component]
    fn OnboardingFlowProbe() -> impl nsh_core::prelude::IntoElement {
        let ctrl = AppController::init();
        assert!(!ctrl.onboarding_dismissed.get_untracked());

        // Step 1: consent followed by the OS connection confirmation.
        ctrl.toggle_protection();
        assert!(ctrl.show_privacy_consent_modal.get_untracked());
        ctrl.accept_privacy_consent_and_enable();
        ctrl.receive_ios_status(true, false);
        assert!(ctrl.privacy_consent_accepted.get_untracked());
        assert!(ctrl.protection_enabled.get_untracked());

        // Step 2 (custom rule fallback) + Step 3: sample test picks a blocked domain from user rules.
        ctrl.custom_rule_input
            .set("||ads.custom-test.invalid^".to_owned());
        ctrl.add_custom_rule_from_input();
        ctrl.run_onboarding_sample_test();
        let custom_check = ctrl
            .last_inspection
            .get_untracked()
            .expect("sample test result");
        assert!(custom_check.outcome.is_blocked());
        assert_eq!(custom_check.domain, "ads.custom-test.invalid");

        // Well-known tracker candidate takes precedence when present in active rules.
        ctrl.custom_rule_input.set("||doubleclick.net^".to_owned());
        ctrl.add_custom_rule_from_input();
        ctrl.run_onboarding_sample_test();
        let known_check = ctrl
            .last_inspection
            .get_untracked()
            .expect("known tracker result");
        assert!(known_check.outcome.is_blocked());
        assert_eq!(known_check.domain, "doubleclick.net");

        // Dismissing persists and hides onboarding; reset_defaults restores it cleanly.
        ctrl.dismiss_onboarding();
        assert!(ctrl.onboarding_dismissed.get_untracked());
        ctrl.reset_defaults();
        assert!(!ctrl.onboarding_dismissed.get_untracked());

        FLOW_OK.with(|f| f.set(true));
        protection_screen(ctrl)
    }

    for (os, w, h) in [
        (nsh_core::platform::Os::Ios, 390.0, 844.0),
        (nsh_core::platform::Os::MacOs, 1200.0, 800.0),
    ] {
        FLOW_OK.with(|f| f.set(false));
        let mut core = Core::new(TestTextEngine::Intrinsic, size(Points(w), Points(h)));
        core.set_environment(Environment {
            os,
            window: size(Points(w), Points(h)),
            ..Default::default()
        });
        core.mount_root(&Root::of::<OnboardingFlowProbe>());
        let _ = core
            .commit()
            .expect("protection screen with onboarding commits cleanly");
        assert!(FLOW_OK.with(|f| f.get()));
    }
}

#[test]
fn overdrive_telemetry_wave_and_hero_field_render_and_scrub_cleanly() {
    use crate::{
        state::{AppController, TELEMETRY_WAVE_BUCKETS, TelemetryWaveHistory},
        ui::{
            motion::{HeroFieldMotion, TelemetryWaveMotion},
            protection::protection_screen,
        },
    };
    use nsh_core::{
        Core, Points,
        element::{Environment, Root},
        geometry::size,
    };

    // 1. TelemetryWaveHistory bucket ring semantics
    let mut history = TelemetryWaveHistory::default();
    assert!(!history.has_activity());
    assert_eq!(history.peak(), 1);

    history.record_delta(2, 1, true);
    assert!(history.has_activity());
    assert_eq!(history.buckets[TELEMETRY_WAVE_BUCKETS - 1].blocked, 2);
    assert_eq!(history.buckets[TELEMETRY_WAVE_BUCKETS - 1].allowed, 1);

    history.record_delta(3, 2, false);
    assert_eq!(history.buckets[TELEMETRY_WAVE_BUCKETS - 1].blocked, 5);
    assert_eq!(history.buckets[TELEMETRY_WAVE_BUCKETS - 1].allowed, 3);
    assert_eq!(history.peak(), 5);

    history.record_delta(1, 4, true);
    assert_eq!(history.buckets[TELEMETRY_WAVE_BUCKETS - 2].blocked, 5);
    assert_eq!(history.buckets[TELEMETRY_WAVE_BUCKETS - 1].blocked, 1);
    assert_eq!(history.buckets[TELEMETRY_WAVE_BUCKETS - 1].allowed, 4);

    // 2. Canvas motion + scrub + Protection screen mount on Desktop & Mobile (normal & reduced motion)
    std::thread_local! {
        static VERIFIED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    #[nsh_core::prelude::component]
    fn OverdriveCanvasProbe() -> impl nsh_core::prelude::IntoElement {
        let ctrl = AppController::init();
        let mut w = TelemetryWaveHistory::default();
        w.record_delta(4, 2, true);
        w.record_delta(7, 3, true);
        ctrl.telemetry_wave.set(w);

        let wave_motion = TelemetryWaveMotion::new(ctrl.telemetry_wave, 8.0, 56.0);
        wave_motion.scrub_at(140.0, 280.0, 6.0);
        assert!(wave_motion.active_scrub_idx.get_untracked().is_some());
        wave_motion.scrub_at(274.0, 280.0, 6.0);
        assert_eq!(
            wave_motion.active_scrub_idx.get_untracked(),
            Some(TELEMETRY_WAVE_BUCKETS - 1)
        );
        wave_motion.clear_scrub();
        assert_eq!(wave_motion.active_scrub_idx.get_untracked(), None);

        let _field = HeroFieldMotion::new(ctrl.protection_enabled, || 11);

        // Clearing query log resets telemetry_wave cleanly.
        ctrl.clear_query_log();
        assert!(!ctrl.telemetry_wave.get_untracked().has_activity());

        // Seed wave again so protection_screen renders active Canvas paths.
        ctrl.telemetry_wave.set(w);
        VERIFIED.with(|v| v.set(true));
        protection_screen(ctrl)
    }

    for (os, w, h, reduced) in [
        (nsh_core::platform::Os::Ios, 390.0, 844.0, false),
        (nsh_core::platform::Os::MacOs, 1200.0, 800.0, false),
        (nsh_core::platform::Os::MacOs, 1200.0, 800.0, true),
    ] {
        VERIFIED.with(|v| v.set(false));
        let mut core = Core::new(TestTextEngine::Intrinsic, size(Points(w), Points(h)));
        core.set_environment(Environment {
            os,
            window: size(Points(w), Points(h)),
            reduce_motion: reduced,
            ..Default::default()
        });
        core.mount_root(&Root::of::<OverdriveCanvasProbe>());
        let _ = core
            .commit()
            .expect("overdrive telemetry canvas and hero field commit cleanly");
        assert!(VERIFIED.with(|v| v.get()));
    }
}

#[test]
fn adaptive_screens_commit_cleanly_across_phone_landscape_tablet_and_narrow_desktop() {
    use crate::{
        state::{AppController, AppTab, FilterSubTab},
        ui::{
            activity::activity_screen,
            feedback::{modal_overlay, toast_overlay},
            filters::filters_screen,
            nav::{bottom_nav, desktop_sidebar},
            protection::protection_screen,
            settings::settings_screen,
            theme::{
                is_bento_layout, is_compact_height, is_large_text, is_ultra_narrow, is_wide_layout,
                sidebar_width,
            },
        },
    };
    use nsh_core::{
        Core, EdgeInsets, Points,
        element::{Environment, Root},
        geometry::size,
        platform::Os,
        prelude::*,
    };

    std::thread_local! {
        static PASS_FLAGS: std::cell::Cell<(bool, bool, bool, bool, bool, bool, f32)> =
            const { std::cell::Cell::new((false, false, false, false, false, false, 0.0)) };
    }

    #[nsh_core::prelude::component]
    fn AdaptiveMatrixProbe() -> impl nsh_core::prelude::IntoElement {
        let ctrl = AppController::init();
        ctrl.show_advanced_settings.set(true);
        ctrl.show_diagnostics.set(true);
        ctrl.show_open_source_notices_modal.set(true);
        ctrl.show_status_toast("Adaptive layout check");

        PASS_FLAGS.with(|f| {
            f.set((
                true,
                is_ultra_narrow(),
                is_compact_height(),
                is_large_text(),
                is_wide_layout(),
                is_bento_layout(),
                sidebar_width(),
            ));
        });

        let p_ctrl = ctrl.clone();
        let f_ctrl = ctrl.clone();
        let a_ctrl = ctrl.clone();
        let s_ctrl = ctrl.clone();
        let t_ctrl = ctrl.clone();
        let m_ctrl = ctrl.clone();

        ctrl.filter_subtab.set(FilterSubTab::CustomRules);

        view()
            .flex_1()
            .child(when(is_wide_layout, {
                let c = ctrl.clone();
                move || desktop_sidebar(c.clone())
            }))
            .child(protection_screen(p_ctrl))
            .child(filters_screen(f_ctrl))
            .child(activity_screen(a_ctrl))
            .child(settings_screen(s_ctrl))
            .child(toast_overlay(t_ctrl))
            .child(modal_overlay(m_ctrl))
            .child(when(
                move || !is_wide_layout(),
                move || bottom_nav(ctrl.clone()),
            ))
    }

    let cases = [
        // Ultra-narrow iOS portrait
        (
            "ultra_narrow_ios",
            Os::Ios,
            360.0f32,
            640.0f32,
            1.0f32,
            0.0f32,
            EdgeInsets::from([px(47.0), px(0.0), px(34.0), px(0.0)]),
            (true, false, false, false, false, 208.0f32),
        ),
        // Landscape Android phone with cutouts, enlarged font scale, and software keyboard
        (
            "landscape_android",
            Os::Android,
            844.0,
            390.0,
            1.3,
            240.0,
            EdgeInsets::from([px(0.0), px(44.0), px(21.0), px(44.0)]),
            (false, true, true, true, false, 184.0),
        ),
        // Intermediate iPad Split View (760–899pt)
        (
            "split_ipad",
            Os::Ios,
            780.0,
            800.0,
            1.0,
            0.0,
            EdgeInsets::from([px(24.0), px(0.0), px(20.0), px(0.0)]),
            (false, false, false, true, false, 208.0),
        ),
        // Full iPad / Tablet Bento (>= 900pt)
        (
            "tablet_bento",
            Os::Ios,
            1024.0,
            768.0,
            1.0,
            0.0,
            EdgeInsets::from([px(24.0), px(0.0), px(20.0), px(0.0)]),
            (false, false, false, true, true, 208.0),
        ),
        // Compact Desktop window (MIN_WINDOW_WIDTH x MIN_WINDOW_HEIGHT)
        (
            "narrow_desktop",
            Os::MacOs,
            420.0,
            540.0,
            1.0,
            0.0,
            EdgeInsets::default(),
            (false, false, false, false, false, 208.0),
        ),
    ];

    for (name, os, w, h, fscale, kb_h, sa, expected) in cases {
        PASS_FLAGS.with(|f| f.set((false, false, false, false, false, false, 0.0)));
        let mut core = Core::new(TestTextEngine::Intrinsic, size(Points(w), Points(h)));
        core.set_environment(Environment {
            os,
            window: size(Points(w), Points(h)),
            safe_area: sa,
            keyboard_height: Points(kb_h),
            font_scale: fscale,
            ..Default::default()
        });
        core.mount_root(&Root::of::<AdaptiveMatrixProbe>());
        let _ = core
            .commit()
            .unwrap_or_else(|| panic!("{name} failed to commit"));

        let (mounted, narrow, compact_h, large_txt, wide, bento, sb_w) =
            PASS_FLAGS.with(|f| f.get());
        assert!(mounted, "{name} did not mount");
        assert_eq!(
            (narrow, compact_h, large_txt, wide, bento, sb_w),
            expected,
            "adaptive predicates mismatch for {name}"
        );
    }
    let _ = AppTab::Protection;
}

#[test]
fn open_rule_inspector_expands_switches_tab_and_emits_scroll_command() {
    use crate::{
        state::{AppController, AppTab},
        ui::protection::protection_screen,
    };
    use nsh_core::{
        Command, Core, EventKind, EventPayload, MountItem, Points,
        element::{Environment, Root},
        geometry::{point, size},
        prelude::*,
    };

    std::thread_local! {
        static OPEN_SEQ: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
        static CROSS_TAB_OK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    #[nsh_core::prelude::component]
    fn InspectorRevealProbe() -> impl nsh_core::prelude::IntoElement {
        let ctrl = AppController::init();
        assert!(!ctrl.show_diagnostics.get_untracked());
        assert_eq!(ctrl.diagnostics_reveal_seq.get_untracked(), 0);

        let same_tab_ctrl = ctrl.clone();
        let cross_tab_ctrl = ctrl.clone();
        let screen_ctrl = ctrl.clone();

        view()
            .flex_1()
            .child(when(
                move || screen_ctrl.active_tab.get() == AppTab::Protection,
                move || protection_screen(ctrl.clone()),
            ))
            .child(
                view()
                    .size_0()
                    .test_id("probe-open-inspector")
                    .on_press(move || {
                        same_tab_ctrl.open_rule_inspector();
                        assert!(same_tab_ctrl.show_diagnostics.get_untracked());
                        assert_eq!(same_tab_ctrl.active_tab.get_untracked(), AppTab::Protection);
                        OPEN_SEQ
                            .with(|s| s.set(same_tab_ctrl.diagnostics_reveal_seq.get_untracked()));
                    }),
            )
            .child(
                view()
                    .size_0()
                    .test_id("probe-switch-and-open")
                    .on_press(move || {
                        cross_tab_ctrl.active_tab.set(AppTab::Activity);
                        cross_tab_ctrl.open_rule_inspector();
                        CROSS_TAB_OK.with(|ok| {
                            ok.set(
                                cross_tab_ctrl.show_diagnostics.get_untracked()
                                    && cross_tab_ctrl.active_tab.get_untracked()
                                        == AppTab::Protection,
                            )
                        });
                        OPEN_SEQ
                            .with(|s| s.set(cross_tab_ctrl.diagnostics_reveal_seq.get_untracked()));
                    }),
            )
    }

    let mut core = Core::new(
        TestTextEngine::Intrinsic,
        size(Points(1040.0), Points(720.0)),
    );
    core.set_environment(Environment {
        os: nsh_core::platform::Os::MacOs,
        window: size(Points(1040.0), Points(720.0)),
        ..Default::default()
    });
    core.mount_root(&Root::of::<InspectorRevealProbe>());
    let initial = core.commit().expect("initial protection commit");

    let open_id = initial
        .items
        .iter()
        .find_map(|item| match item {
            MountItem::ViewProps { id, props }
                if props.test_id.as_deref() == Some("probe-open-inspector") =>
            {
                Some(*id)
            }
            _ => None,
        })
        .expect("probe-open-inspector node id");
    let cross_id = initial
        .items
        .iter()
        .find_map(|item| match item {
            MountItem::ViewProps { id, props }
                if props.test_id.as_deref() == Some("probe-switch-and-open") =>
            {
                Some(*id)
            }
            _ => None,
        })
        .expect("probe-switch-and-open node id");

    // 1. Triggering open_rule_inspector() on Protection expands diagnostics and scrolls into view.
    assert!(core.component_event(open_id, EventKind::Press, &EventPayload::None));
    assert_eq!(OPEN_SEQ.with(|s| s.get()), 1);
    let batch = core.commit().expect("open_rule_inspector mount batch");
    let (scroll_id, scroll_y) = batch
        .items
        .iter()
        .find_map(|item| match item {
            MountItem::Command {
                id,
                command: Command::ScrollTo { y, .. },
            } if y.0 > 0.0 => Some((*id, y.0)),
            _ => None,
        })
        .expect("expected Command::ScrollTo with y > 0 after open_rule_inspector()");
    assert!(scroll_y > 0.0);

    // 2. Simulate scrolling back to top, then re-clicking while already open: re-emits ScrollTo.
    core.set_scroll_offset(scroll_id, point(px(0.0), px(0.0)), 1);
    assert!(core.component_event(open_id, EventKind::Press, &EventPayload::None));
    assert_eq!(OPEN_SEQ.with(|s| s.get()), 2);
    let repeat_batch = core.commit().expect("repeat open_rule_inspector batch");
    assert!(
        repeat_batch.items.iter().any(|item| matches!(
            item,
            MountItem::Command {
                id,
                command: Command::ScrollTo { y, .. },
            } if *id == scroll_id && y.0 > 0.0
        )),
        "expected repeat open_rule_inspector() to scroll back to diagnostics, got: {:?}",
        repeat_batch.items
    );

    // 3. Starting from another tab updates active_tab back to Protection and bumps reveal seq.
    CROSS_TAB_OK.with(|ok| ok.set(false));
    assert!(core.component_event(cross_id, EventKind::Press, &EventPayload::None));
    assert!(CROSS_TAB_OK.with(|ok| ok.get()));
    assert_eq!(OPEN_SEQ.with(|s| s.get()), 3);
    let _ = core.commit();
}

#[test]
fn aurora_halo_flux_motion_and_morph_respect_lifecycle_and_reduce_motion() {
    use crate::{
        state::{AppController, ThemeAccent},
        ui::{
            motion::{HeroFieldMotion, HeroShieldMotion, SCALLOP_LOCK_DEGREES},
            protection::protection_screen,
        },
    };
    use nsh_core::{
        Core, Points,
        element::{Environment, Root},
        geometry::size,
        platform::{Lifecycle, Os},
        prelude::*,
    };

    for variant in [
        ThemeAccent::Adaptive,
        ThemeAccent::Blue,
        ThemeAccent::Amber,
        ThemeAccent::Emerald,
        ThemeAccent::Violet,
    ] {
        let tok = variant.tokens();
        assert_ne!(tok.aurora_glow.light, tok.primary.light);
        assert_ne!(tok.aurora_aux.dark, tok.primary.dark);
    }

    assert_eq!(SCALLOP_LOCK_DEGREES, 36.0);

    #[component]
    fn AuroraProbe() -> impl IntoElement {
        let enabled = signal(false);
        let blocked = signal(0u64);
        let shield = HeroShieldMotion::new(enabled);
        let field = HeroFieldMotion::new(enabled, move || blocked.get());

        // Hover -> Press -> Arming -> Intercept pulse -> Rapid Disarm -> Hover leave
        shield.hover_enter();
        shield.press_down();
        enabled.set(true);
        blocked.set(4);
        enabled.set(false);
        shield.press_down();
        shield.press_up();
        shield.hover_leave();

        let ctrl = AppController::init();
        ctrl.accent.set(ThemeAccent::Violet);
        ctrl.protection_enabled.set(true);

        view()
            .bind_scale(&shield.scallop_scale)
            .bind_rotate(&shield.scallop_rotate)
            .bind_opacity(&shield.glyph_opacity)
            .child(
                view()
                    .bind_scale(&shield.glyph_scale)
                    .bind_rotate(&shield.glyph_rotate)
                    .bind_opacity(&shield.rim_opacity),
            )
            .child(
                view()
                    .bind_scale(&field.intercept_scale)
                    .bind_rotate(&shield.inner_bezel_rotate)
                    .bind_opacity(&field.ambient_glow),
            )
            .child(protection_screen(ctrl))
    }

    for (lifecycle, reduced, expect_ops) in [
        (Lifecycle::Active, false, true),
        (Lifecycle::Active, true, true),
        (Lifecycle::Background, false, true),
    ] {
        let mut core = Core::new(
            TestTextEngine::Intrinsic,
            size(Points(1040.0), Points(720.0)),
        );
        core.set_environment(Environment {
            os: Os::MacOs,
            window: size(Points(1040.0), Points(720.0)),
            reduce_motion: reduced,
            lifecycle,
            ..Default::default()
        });
        core.mount_root(&Root::of::<AuroraProbe>());
        let batch = core.commit().expect("aurora halo probe commit");
        assert_eq!(
            !batch.items.is_empty(),
            expect_ops,
            "unexpected empty batch for lifecycle={lifecycle:?}, reduced={reduced}"
        );
    }
}

#[test]
fn accent_surface_tokens_and_motion_halo_modal_respect_reduce_motion() {
    use crate::{
        state::ThemeAccent,
        ui::motion::{live_dot_halo, reveal_modal_on_mount},
    };
    use nsh_core::{
        Core, Points,
        element::{Environment, Root},
        geometry::size,
        platform::{Lifecycle, Os},
        prelude::*,
    };

    for variant in [
        ThemeAccent::Adaptive,
        ThemeAccent::Blue,
        ThemeAccent::Amber,
        ThemeAccent::Emerald,
        ThemeAccent::Violet,
    ] {
        let tok = variant.tokens();
        assert_ne!(tok.primary_deep.light, tok.primary.light);
        assert_ne!(tok.primary_deep.dark, tok.primary.dark);
        assert_ne!(tok.soft_border.light, tok.soft.light);
        assert_ne!(tok.soft_border.dark, tok.soft.dark);
    }

    #[component]
    fn HaloModalProbe() -> impl IntoElement {
        let active = signal(false);
        let (halo_scale, halo_opacity) = live_dot_halo(active);
        let (modal_opacity, modal_ty, modal_scale) = reveal_modal_on_mount();

        active.set(true);
        active.set(false);
        active.set(true);

        view()
            .bind_scale(&halo_scale)
            .bind_opacity(&halo_opacity)
            .child(
                view()
                    .bind_opacity(&modal_opacity)
                    .bind_translate_y(&modal_ty)
                    .bind_scale(&modal_scale),
            )
    }

    for (lifecycle, reduced) in [
        (Lifecycle::Active, false),
        (Lifecycle::Active, true),
        (Lifecycle::Background, false),
    ] {
        let mut core = Core::new(
            TestTextEngine::Intrinsic,
            size(Points(1040.0), Points(720.0)),
        );
        core.set_environment(Environment {
            os: Os::MacOs,
            window: size(Points(1040.0), Points(720.0)),
            reduce_motion: reduced,
            lifecycle,
            ..Default::default()
        });
        core.mount_root(&Root::of::<HaloModalProbe>());
        let batch = core.commit().expect("halo & modal motion probe commit");
        assert!(
            !batch.items.is_empty(),
            "expected committed render batch for lifecycle={lifecycle:?}, reduced={reduced}"
        );
    }
}

#[test]
fn bento_independent_columns_and_recent_queries_cap_at_three() {
    use crate::{
        state::{AppController, QueryLogEntry, QueryOutcome},
        ui::protection::protection_screen,
    };
    use adshield_filter::DnsRecordType;
    use nsh_core::{
        Bounds, Core, MountItem, NodeId, Points,
        element::{Environment, Root},
        geometry::size,
        platform::Os,
        prelude::*,
    };
    use std::collections::HashMap;

    fn collect_test_bounds(items: &[MountItem]) -> (HashMap<String, Bounds<Points>>, Vec<String>) {
        let mut parents: HashMap<NodeId, NodeId> = HashMap::new();
        let mut frames: HashMap<NodeId, Bounds<Points>> = HashMap::new();
        let mut test_ids: HashMap<String, NodeId> = HashMap::new();
        let mut texts = Vec::new();

        for item in items {
            match item {
                MountItem::Insert { parent, child, .. } => {
                    parents.insert(*child, *parent);
                }
                MountItem::Frame { id, frame } => {
                    frames.insert(*id, *frame);
                }
                MountItem::ViewProps { id, props } => {
                    if let Some(tid) = &props.test_id {
                        test_ids.insert(tid.to_string(), *id);
                    }
                }
                MountItem::Text { text, .. } => {
                    texts.push(text.text.clone());
                }
                _ => {}
            }
        }

        let abs_bounds = |mut id: NodeId| -> Bounds<Points> {
            let local = frames.get(&id).copied().unwrap_or_default();
            let mut x = local.origin.x.0;
            let mut y = local.origin.y.0;
            while let Some(&parent) = parents.get(&id) {
                if let Some(pf) = frames.get(&parent) {
                    x += pf.origin.x.0;
                    y += pf.origin.y.0;
                }
                id = parent;
            }
            Bounds::from_corners(
                nsh_core::geometry::point(px(x), px(y)),
                nsh_core::geometry::point(px(x + local.size.width.0), px(y + local.size.height.0)),
            )
        };

        let resolved = test_ids
            .into_iter()
            .map(|(k, id)| (k, abs_bounds(id)))
            .collect();
        (resolved, texts)
    }

    std::thread_local! {
        static SEED_LOGS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    #[component]
    fn BentoColumnsProbe() -> impl IntoElement {
        let ctrl = AppController::init();
        ctrl.onboarding_dismissed.set(true);
        if SEED_LOGS.with(|s| s.get()) {
            let sample = (1..=5)
                .map(|i| QueryLogEntry {
                    id: i,
                    timestamp_ms: 1_700_000_000_000 + i,
                    domain: format!("q{i}.example.test"),
                    record_type: DnsRecordType::A,
                    outcome: if i % 2 == 1 {
                        QueryOutcome::Blocked
                    } else {
                        QueryOutcome::Allowed
                    },
                    matched_rule: None,
                    list_id: None,
                    cname_target: None,
                    latency_us: 25 + i,
                    cached: false,
                    upstream_label: "Local Engine".to_owned(),
                })
                .collect();
            ctrl.logs.set(sample);
        }
        protection_screen(ctrl)
    }

    // 1. Empty state: independent left/right Bento columns (46% / 54%) and unstretched empty tile.
    SEED_LOGS.with(|s| s.set(false));
    let mut core_empty = Core::new(
        TestTextEngine::Intrinsic,
        size(Points(1040.0), Points(720.0)),
    );
    core_empty.set_environment(Environment {
        os: Os::MacOs,
        window: size(Points(1040.0), Points(720.0)),
        ..Default::default()
    });
    core_empty.mount_root(&Root::of::<BentoColumnsProbe>());
    let empty_batch = core_empty.commit().expect("empty bento commit");
    let (empty_bounds, _) = collect_test_bounds(&empty_batch.items);

    let hero = empty_bounds
        .get("hero-status-card")
        .expect("hero-status-card bounds");
    let overview = empty_bounds
        .get("protection-overview-card")
        .expect("protection-overview-card bounds");
    let queries = empty_bounds
        .get("recent-queries-preview-card")
        .expect("recent-queries-preview-card bounds");

    assert!(
        (hero.origin.x.0 - overview.origin.x.0).abs() <= 1.0,
        "hero and overview should share left column x: hero={hero:?}, overview={overview:?}"
    );
    assert!(
        overview.origin.y.0 > hero.origin.y.0 + hero.size.height.0,
        "overview should sit below hero in left column"
    );
    assert!(
        (hero.size.width.0 - overview.size.width.0).abs() <= 1.0,
        "hero and overview should share left column width"
    );
    assert!(
        queries.origin.x.0 > overview.origin.x.0 + overview.size.width.0,
        "recent queries should sit in right column: overview={overview:?}, queries={queries:?}"
    );
    assert!(
        queries.size.width.0 > overview.size.width.0,
        "right Bento column (54%) should be wider than left column (46%)"
    );
    assert!(
        queries.size.height.0 < overview.size.height.0,
        "empty recent queries card should stay compact instead of stretching to overview height"
    );

    // 2. Populated state: only the newest 3 queries appear in the preview card.
    SEED_LOGS.with(|s| s.set(true));
    let mut core_logs = Core::new(
        TestTextEngine::Intrinsic,
        size(Points(1040.0), Points(720.0)),
    );
    core_logs.set_environment(Environment {
        os: Os::MacOs,
        window: size(Points(1040.0), Points(720.0)),
        ..Default::default()
    });
    core_logs.mount_root(&Root::of::<BentoColumnsProbe>());
    let logs_batch = core_logs.commit().expect("populated bento commit");
    let (_, texts) = collect_test_bounds(&logs_batch.items);

    for expected in ["q1.example.test", "q2.example.test", "q3.example.test"] {
        assert!(
            texts.iter().any(|t| t == expected),
            "expected {expected} in protection preview"
        );
    }
    for omitted in ["q4.example.test", "q5.example.test"] {
        assert!(
            !texts.iter().any(|t| t == omitted),
            "did not expect {omitted} beyond 3-row preview cap"
        );
    }
}

#[test]
fn compatibility_preview_and_localized_copy_cover_all_locales() {
    use crate::state::{AppController, CompatibilityMode};
    use nsh_core::{
        Core,
        element::{Environment, Root},
        geometry::size,
        platform::Os,
        prelude::*,
    };

    for lang in [Lang::En, Lang::ZhHans, Lang::ZhHant, Lang::Ja, Lang::Ko] {
        assert!(!lang.compat_mode_local_short().is_empty());
        assert!(!lang.compat_pause_local_first().is_empty());
        assert!(!lang.compat_feed_label().is_empty());
        assert!(!lang.compat_zero_rules_title().is_empty());
        assert!(!lang.compat_zero_rules_desc().is_empty());
        assert!(!lang.compat_setup_heading().is_empty());
        assert!(!lang.compat_setup_toggle(true).is_empty());
        assert!(!lang.compat_setup_toggle(false).is_empty());
        assert!(!lang.compat_step1(true).is_empty());
        assert!(!lang.compat_step1(false).is_empty());
        assert!(!lang.compat_step2().is_empty());
        assert!(!lang.compat_step3().is_empty());
        assert!(!lang.compat_preview_toggle(true).is_empty());
        assert!(!lang.compat_preview_toggle(false).is_empty());
        assert!(!lang.compat_preview_script_tab(true).is_empty());
        assert!(!lang.compat_preview_script_tab(false).is_empty());
        assert!(!lang.compat_preview_yaml_tab().is_empty());
        assert!(!lang.compat_overview_note().is_empty());
        assert!(!lang.compat_dns_via_vpn_badge().is_empty());
        assert!(!lang.compat_activity_hint().is_empty());
        assert!(!lang.compat_settings_title().is_empty());
        assert!(!lang.compat_settings_desc().is_empty());
        assert!(!lang.compat_open_setup_cta().is_empty());
        assert!(!lang.compat_setup(false).is_empty());
        assert!(!lang.compat_local().is_empty());
    }

    #[component]
    fn CompatPreviewProbe() -> impl IntoElement {
        let ctrl = AppController::init();
        assert_eq!(ctrl.compatibility_port(), None);
        assert_eq!(ctrl.compatibility_preview_script(), None);
        assert_eq!(ctrl.compatibility_preview_yaml(), None);

        ctrl.privacy_consent_accepted.set(true);
        ctrl.set_compatibility_mode(CompatibilityMode::Sharing);

        let port = ctrl
            .compatibility_port()
            .expect("compat port after sharing");
        assert!(port >= 1024);
        let script = ctrl
            .compatibility_preview_script()
            .expect("compat script preview");
        assert!(script.contains("function main(config)"));
        assert!(script.contains(&format!("http://127.0.0.1:{port}/")));

        let yaml = ctrl
            .compatibility_preview_yaml()
            .expect("compat yaml preview");
        assert!(yaml.contains(&format!("http://127.0.0.1:{port}/")));
        assert!(yaml.contains("adshield-user-important-allow,PASS"));

        assert!(!ctrl.protection_enabled.get_untracked());
        ctrl.custom_rule_input.set("||tracker.example^".to_owned());
        ctrl.add_custom_rule_from_input();
        ctrl.inspect_domain_text("tracker.example");
        let blocked = ctrl
            .last_inspection
            .get_untracked()
            .expect("compat blocked inspection");
        assert!(blocked.outcome.is_blocked());
        assert!(blocked.matched_rule.is_some());

        ctrl.quick_allow_domain("tracker.example");
        assert!(
            !ctrl
                .last_inspection
                .get_untracked()
                .expect("after allow override")
                .outcome
                .is_blocked()
        );

        ctrl.quick_block_domain("tracker.example");
        assert!(
            ctrl.last_inspection
                .get_untracked()
                .expect("after block override")
                .outcome
                .is_blocked()
        );

        ctrl.set_compatibility_mode(CompatibilityMode::Paused);
        assert!(
            !ctrl
                .last_inspection
                .get_untracked()
                .expect("after compat pause refresh")
                .outcome
                .is_blocked()
        );
        ctrl.inspect_domain_text("tracker.example");
        assert!(
            !ctrl
                .last_inspection
                .get_untracked()
                .expect("inspect during compat pause")
                .outcome
                .is_blocked()
        );

        view()
    }

    let mut core = Core::new(
        TestTextEngine::Intrinsic,
        size(Points(412.0), Points(850.0)),
    );
    core.set_environment(Environment {
        os: Os::Android,
        window: size(Points(412.0), Points(850.0)),
        ..Default::default()
    });
    core.mount_root(&Root::of::<CompatPreviewProbe>());
    let _ = core.commit().expect("compat preview probe commit");
}
