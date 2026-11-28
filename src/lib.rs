//! AdShield — Open-source all-platform local encrypted DNS & privacy firewall built with NSH + Rust
//! targeting iOS (iPhone/iPad), Android (Phone/Tablet), macOS, Windows, Linux, and Web (WASM).

pub mod control_plane;
pub mod desktop_shell;
pub mod i18n;
pub mod logging;
pub mod mobile_platform;
pub mod state;
#[cfg(not(target_arch = "wasm32"))]
pub mod system_proxy;
pub mod ui;

use std::{cell::Cell, rc::Rc};

use nsh_core::{
    LayoutAnimation,
    desktop::{WindowAttributes, WindowFrame, WindowMode},
    element::{
        animate_layout,
        desktop::{current_window, window as app_window},
    },
    platform::Lifecycle,
    prelude::*,
};

/// Minimum desktop window content size (in logical points) so compact navigation,
/// the hero status card, and overlays never crush or overlap.
pub const MIN_WINDOW_WIDTH: f32 = 420.0;
pub const MIN_WINDOW_HEIGHT: f32 = 540.0;

use crate::{
    desktop_shell::install_platform_shell,
    state::{AppController, AppTab},
    ui::{
        activity::activity_screen,
        feedback::feedback_overlay,
        filters::filters_screen,
        motion::adaptive_nav_motion,
        nav::{bottom_nav, desktop_sidebar, top_header},
        protection::protection_screen,
        settings::settings_screen,
        theme::{Palette, is_wide_layout},
    },
};

/// Exposes the Rust root component to NSH runners (`nsh run`, `nsh test`, `nsh package`).
#[native_module("adshield/native")]
fn native(registry: &mut Registry) {
    // Initialize AdShield's `tracing` system logger before NSH's runner installs its fallback logger.
    crate::logging::init();
    registry.register::<App>();
    #[cfg(not(target_arch = "wasm32"))]
    registry.fake(
        "system_proxy",
        std::sync::Arc::new(crate::system_proxy::HeadlessSystemProxyFake),
    );
}

/// Root AdShield application component rendered natively across all NSH platforms:
/// iOS (UIKit), Android (Android Views), macOS (AppKit), Windows (Win32), Linux (GTK),
/// GPUI, Terminal (TUI), and Web (WASM).
#[component]
pub fn App() -> impl IntoElement {
    crate::logging::init();
    let ctrl = AppController::init();
    install_platform_shell(&ctrl);

    let is_desktop = ctrl.platform.is_desktop;
    let window_open = ctrl.window_open;

    // On mobile/web (no desktop Window wrapper), track OS app lifecycle directly so backgrounding
    // pauses UI timers, releases UI-cloned telemetry snapshots, and syncs the persistent
    // lock-screen / notification-shade status card cleanly.
    if !is_desktop {
        let vis_ctrl = ctrl.clone();
        let prev_lc = Cell::new(Lifecycle::Active);
        effect(move || {
            let lc = lifecycle();
            let prev = prev_lc.replace(lc);
            vis_ctrl.set_ui_visible(lc != Lifecycle::Background);
            if vis_ctrl.is_mobile() {
                if lc != Lifecycle::Active {
                    vis_ctrl.sync_mobile_status_notification(false);
                } else if prev != Lifecycle::Active {
                    vis_ctrl.refresh_mobile_runtime_status();
                }
            }
        });
    }

    let content_ctrl = ctrl.clone();
    let content = move || {
        // Ensure desktop window resize commits (both breakpoint swaps and intermediate text wrapping/reflow)
        // place and rasterize affected views immediately instead of deferring text nodes during live resize.
        if is_desktop {
            let prev_window_size = Rc::new(Cell::new(window()));
            effect(move || {
                let next = window();
                if prev_window_size.replace(next) != next {
                    animate_layout(LayoutAnimation::default());
                }
            });
        }

        // Bind live WindowRef, clamp narrow saved bounds, and switch into quiet background mode
        // whenever the window is minimized, hidden (Cmd+H), or OS lifecycle enters Background.
        if is_desktop {
            let win = current_window();
            content_ctrl.bind_main_window(win.clone());
            let unbind_ctrl = content_ctrl.clone();
            cleanup(move || {
                unbind_ctrl.unbind_main_window();
            });

            let vis_ctrl = content_ctrl.clone();
            let vis_win = win.clone();
            effect(move || {
                let is_open = vis_ctrl.window_open.get();
                let os_active = lifecycle() != Lifecycle::Background;
                let win_shown = vis_win.state().is_none_or(|s| s.visible && !s.minimized);
                vis_ctrl.set_ui_visible(is_open && os_active && win_shown);
            });

            let clamped = Rc::new(Cell::new(false));
            effect(move || {
                if clamped.get() {
                    return;
                }
                let Some(state) = win.state() else {
                    return;
                };
                clamped.set(true);
                if state.mode != WindowMode::Normal {
                    return;
                }
                let cur_w = state.content_bounds.size.width.0;
                let cur_h = state.content_bounds.size.height.0;
                if cur_w < MIN_WINDOW_WIDTH || cur_h < MIN_WINDOW_HEIGHT {
                    let chrome_w = (state.bounds.size.width.0 - cur_w).max(0.0);
                    let chrome_h = (state.bounds.size.height.0 - cur_h).max(0.0);
                    let mut frame = WindowFrame::default();
                    if cur_w < MIN_WINDOW_WIDTH {
                        frame.width = Some(px(MIN_WINDOW_WIDTH + chrome_w));
                    }
                    if cur_h < MIN_WINDOW_HEIGHT {
                        frame.height = Some(px(MIN_WINDOW_HEIGHT + chrome_h));
                    }
                    win.set_bounds(frame);
                }
            });
        }

        let active_tab = content_ctrl.active_tab;
        let sidebar_ctrl = content_ctrl.clone();
        let header_ctrl = content_ctrl.clone();
        let overlay_ctrl = content_ctrl.clone();
        let dock_ctrl = content_ctrl.clone();
        let protection_ctrl = content_ctrl.clone();
        let filters_ctrl = content_ctrl.clone();
        let activity_ctrl = content_ctrl.clone();
        let settings_ctrl = content_ctrl.clone();
        let (tab_op, tab_tx, tab_ty) = adaptive_nav_motion(active_tab, AppTab::index);

        view()
            .flex_1()
            .flex_row()
            .bg(Palette::CANVAS)
            .text_color(Palette::TEXT_PRIMARY)
            // Desktop / Tablet left navigation sidebar on wide viewports (>= 760pt).
            .child(when(is_wide_layout, move || {
                desktop_sidebar(sidebar_ctrl.clone())
            }))
            .child(
                view()
                    .relative()
                    .flex_1()
                    .min_w(px(0.0))
                    .pt_safe_area()
                    .pr_safe_area()
                    .style_when(is_wide_layout, |s| s.pb_safe_area())
                    .style_when(move || !is_wide_layout(), |s| s.pl_safe_area())
                    .child(top_header(header_ctrl.clone()))
                    .child(
                        view()
                            .flex_1()
                            .overflow_hidden()
                            .bind_opacity(&tab_op)
                            .bind_translate_x(&tab_tx)
                            .bind_translate_y(&tab_ty)
                            .child(when(
                                move || active_tab.get() == AppTab::Protection,
                                move || protection_screen(protection_ctrl.clone()),
                            ))
                            .child(when(
                                move || active_tab.get() == AppTab::Filters,
                                move || filters_screen(filters_ctrl.clone()),
                            ))
                            .child(when(
                                move || active_tab.get() == AppTab::Activity,
                                move || activity_screen(activity_ctrl.clone()),
                            ))
                            .child(when(
                                move || active_tab.get() == AppTab::Settings,
                                move || settings_screen(settings_ctrl.clone()),
                            )),
                    )
                    // Global floating Toast + Privacy Consent & Deep-Link confirmation modals.
                    .child(feedback_overlay(overlay_ctrl.clone()))
                    // Mobile pill NavigationDock anchored cleanly below the scroll viewport
                    // on compact screens (< 760pt) so it never covers or blocks taps on page content.
                    .child(when(
                        move || !is_wide_layout(),
                        move || bottom_nav(dock_ctrl.clone()),
                    )),
            )
    };

    let mut window_attrs = WindowAttributes::default();
    window_attrs.min_size = Some(Some(size(px(MIN_WINDOW_WIDTH), px(MIN_WINDOW_HEIGHT))));

    let close_ctrl = ctrl;
    app_window()
        .id("main")
        .open(window_open)
        .on_open_change(move |change| {
            if !change.open {
                close_ctrl.enter_window_closed_background();
            }
        })
        .title("AdShield")
        .default_size(size(px(1040.0), px(720.0)))
        .restore_bounds(true)
        .attributes(window_attrs)
        .content(content)
}

#[cfg(test)]
mod tests {
    use adshield_dns::{UPSTREAM_PRESETS, upstream_preset_by_id};
    use adshield_filter::{
        BUILTIN_PRESETS, DnsRecordType, FilterEngine, FilterEngineBuilder, GithubMirrorMode,
    };

    #[cfg(all(
        feature = "desktop-updater",
        not(any(target_os = "ios", target_os = "android", target_arch = "wasm32"))
    ))]
    use crate::state::{is_newer_semver, parse_github_release_version};
    use crate::{
        i18n::{AppLanguage, Lang, resolve_locale_tag},
        state::{
            CustomRuleMode, MAX_SUBSCRIPTION_PAYLOAD_BYTES, OPEN_SOURCE_NOTICES_TEXT,
            PendingDeepLink, ThemeAccent, build_local_import_metadata,
            default_upstream_id_for_lang, derive_subscription_name_from_url,
            display_url_without_query, domain_matches_important_rule, format_user_rule_input,
            has_packaged_updater, parse_persisted_state, percent_decode_simple,
            validate_custom_subscription_url, validate_subscription_payload,
        },
    };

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
            validate_subscription_payload(None, b"{\"error\":\"https://example.com/404\"}",)
                .is_err()
        );
        assert!(
            validate_subscription_payload(Some("text/plain"), b"! only comments\n# none").is_err()
        );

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
            AttributedText, Core, LayoutAnimation, MountItem, Points, Size, TextEngine, TextLayout,
            element::{Environment, Root},
            geometry::size,
        };
        use std::sync::Arc;

        struct DummyEngine;
        struct DummyLayout;
        impl TextEngine for DummyEngine {
            type Prepared = usize;
            fn prepare(&self, text: &AttributedText) -> usize {
                text.text.chars().count()
            }
            fn measure(&self, &chars: &usize, max_w: Option<Points>) -> Size<Points> {
                let w = chars as f32 * 8.0;
                match max_w {
                    Some(m) if w > m.0 && m.0 > 0.0 => size(m, Points(16.0)),
                    _ => size(Points(w), Points(16.0)),
                }
            }
            fn layout(&self, _: &usize, _: Size<Points>) -> TextLayout {
                TextLayout(Arc::new(DummyLayout))
            }
        }

        let mut core = Core::new(DummyEngine, size(Points(1040.0), Points(720.0)));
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
                        batch
                            .items
                            .iter()
                            .any(|item| matches!(item, MountItem::Text { text, .. } if text.text == expected)),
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
            AttributedText, Core, Points, Size, TextEngine, TextLayout,
            element::{Environment, Root},
            geometry::size,
        };
        use std::sync::Arc;

        struct DummyEngine;
        struct DummyLayout;
        impl TextEngine for DummyEngine {
            type Prepared = usize;
            fn prepare(&self, text: &AttributedText) -> usize {
                text.text.chars().count()
            }
            fn measure(&self, &chars: &usize, _: Option<Points>) -> Size<Points> {
                size(Points(chars as f32 * 8.0), Points(16.0))
            }
            fn layout(&self, _: &usize, _: Size<Points>) -> TextLayout {
                TextLayout(Arc::new(DummyLayout))
            }
        }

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
            ctrl.ensure_export_ready();

            assert!(!ctrl.logs.get_untracked().is_empty());
            assert!(!ctrl.top_blocked.get_untracked().is_empty());
            assert!(!ctrl.export_content.get_untracked().is_empty());

            // Enter quiet background mode: UI snapshots are released while the core keeps recording.
            ctrl.enter_window_closed_background();
            assert!(!ctrl.window_open.get_untracked());
            assert!(!ctrl.ui_visible.get_untracked());
            assert!(ctrl.logs.get_untracked().is_empty());
            assert!(ctrl.top_blocked.get_untracked().is_empty());
            assert!(ctrl.export_content.get_untracked().is_empty());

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

        let mut core = Core::new(DummyEngine, size(Points(1040.0), Points(720.0)));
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
            AttributedText, Core, Points, Size, TextEngine, TextLayout,
            element::{Environment, Root},
            geometry::size,
        };
        use std::sync::Arc;

        struct DummyEngine;
        struct DummyLayout;
        impl TextEngine for DummyEngine {
            type Prepared = usize;
            fn prepare(&self, text: &AttributedText) -> usize {
                text.text.chars().count()
            }
            fn measure(&self, &chars: &usize, _: Option<Points>) -> Size<Points> {
                size(Points(chars as f32 * 8.0), Points(16.0))
            }
            fn layout(&self, _: &usize, _: Size<Points>) -> TextLayout {
                TextLayout(Arc::new(DummyLayout))
            }
        }

        thread_local! {
            static COMPLETED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        }

        #[nsh_core::prelude::component]
        fn ComplianceProbe() -> impl nsh_core::prelude::IntoElement {
            let ctrl = AppController::init();

            // 0. Pure BYOL default: 0 bundled subscriptions, 0 rules, Auto GitHub mirror,
            //    and empty Safari Content Blocker export (`[]`) works cleanly.
            assert!(ctrl.subscriptions.get_untracked().is_empty());
            assert_eq!(ctrl.engine_stats.get_untracked().total_dns_rules(), 0);
            assert_eq!(
                ctrl.github_mirror_mode.get_untracked(),
                GithubMirrorMode::Auto
            );
            ctrl.ensure_export_ready();
            assert_eq!(ctrl.export_content.get_untracked().trim(), "[]");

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

        let mut core = Core::new(DummyEngine, size(Points(390.0), Points(844.0)));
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

    #[cfg(all(
        feature = "desktop-updater",
        not(any(target_os = "ios", target_os = "android", target_arch = "wasm32"))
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
        let tampered =
            r#"{"tag_name":"v9.9.9","html_url":"https://attacker.example.test/release"}"#;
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
            AttributedText, Core, MountItem, Points, Size, TextEngine, TextLayout,
            element::{Environment, Root},
            geometry::size,
            prelude::*,
        };
        use std::sync::Arc;

        assert_eq!(AppTab::Protection.index(), 0);
        assert_eq!(AppTab::Filters.index(), 1);
        assert_eq!(AppTab::Activity.index(), 2);
        assert_eq!(AppTab::Settings.index(), 3);
        assert_eq!(FilterSubTab::Subscriptions.index(), 0);
        assert_eq!(FilterSubTab::CustomRules.index(), 1);
        assert_eq!(FilterSubTab::Export.index(), 2);

        struct DummyEngine;
        struct DummyLayout;
        impl TextEngine for DummyEngine {
            type Prepared = usize;
            fn prepare(&self, text: &AttributedText) -> usize {
                text.text.chars().count()
            }
            fn measure(&self, &chars: &usize, _: Option<Points>) -> Size<Points> {
                size(Points(chars as f32 * 8.0), Points(16.0))
            }
            fn layout(&self, _: &usize, _: Size<Points>) -> TextLayout {
                TextLayout(Arc::new(DummyLayout))
            }
        }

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

        let mut core = Core::new(DummyEngine, size(Points(390.0), Points(844.0)));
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

        let mut reduced_core = Core::new(DummyEngine, size(Points(412.0), Points(915.0)));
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
            AttributedText, Core, Points, Size, TextEngine, TextLayout,
            element::{Environment, Root},
            geometry::size,
        };
        use std::sync::Arc;

        struct DummyEngine;
        struct DummyLayout;
        impl TextEngine for DummyEngine {
            type Prepared = usize;
            fn prepare(&self, text: &AttributedText) -> usize {
                text.text.chars().count()
            }
            fn measure(&self, &chars: &usize, _: Option<Points>) -> Size<Points> {
                size(Points(chars as f32 * 8.0), Points(16.0))
            }
            fn layout(&self, _: &usize, _: Size<Points>) -> TextLayout {
                TextLayout(Arc::new(DummyLayout))
            }
        }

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

            // 3. `sdns://` deep link parses a valid DoH stamp and queues explicit confirmation.
            // Minimal valid DoH stamp: proto=0x02, props=0 (8B), addr="1.1.1.1", hashes=0, host="dns.example.test", path="/dns-query"
            let valid_sdns =
                "sdns://AgAAAAAAAAAABzEuMS4xLjEAEGRucy5leGFtcGxlLnRlc3QKL2Rucy1xdWVyeQ";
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

        let mut core = Core::new(DummyEngine, size(Points(1040.0), Points(720.0)));
        core.set_environment(Environment {
            os: nsh_core::platform::Os::MacOs,
            window: size(Points(1040.0), Points(720.0)),
            ..Default::default()
        });
        core.mount_root(&Root::of::<Phase5Probe>());
        let _ = core.commit();
        assert!(OK.with(|flag| flag.get()));
    }
}
