//! AdShield — Open-source all-platform ad & tracker blocker built with NSH + Rust
//! targeting iOS (iPhone/iPad), Android (Phone/Tablet), macOS, Windows, Linux, and Web (WASM).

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
            // FlClash Desktop / Tablet left navigation sidebar on wide viewports (>= 760pt).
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
                    // Global floating Toast (top-center).
                    .child(feedback_overlay(overlay_ctrl.clone()))
                    // FlClash Mobile pill NavigationDock anchored cleanly below the scroll viewport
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
    use adshield_filter::{FilterEngineBuilder, GithubMirrorMode};

    use crate::{
        i18n::{AppLanguage, Lang, resolve_locale_tag},
        state::{
            CustomRuleMode, MAX_SUBSCRIPTION_PAYLOAD_BYTES, ThemeAccent,
            domain_matches_important_rule, format_user_rule_input, parse_persisted_state,
            percent_decode_simple, validate_subscription_payload,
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
            format_user_rule_input("DOMAIN-SUFFIX,ad.test,REJECT", CustomRuleMode::Block),
            Some("DOMAIN-SUFFIX,ad.test,REJECT".to_owned())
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
                b"! AdGuard list\n||ad.example.test^\n",
            )
            .is_ok()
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
             ||regular-ad.example^\n",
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
            "regular-ad.example"
        ));
    }

    #[test]
    fn decodes_deep_link_query_values_and_exposes_theme_accents() {
        assert_eq!(
            percent_decode_simple("https%3A%2F%2Fexample.com%2Fads+list.txt"),
            "https://example.com/ads list.txt"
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
    fn migrates_legacy_persisted_state_to_enable_builtin_video_shield_while_respecting_opt_out() {
        // Legacy v1 snapshot before `known_presets` existed: auto-enables `video-ads-shield`
        // while keeping user's disabled v1 preset (`oisd-small`) disabled, and defaults GitHub
        // subscriptions to smart acceleration (`GithubMirrorMode::Auto`).
        let legacy_json = r#"{"enabled_presets":["adguard-dns","anti-ad-cn"]}"#;
        let migrated = parse_persisted_state(legacy_json);
        assert_eq!(migrated.github_mirror_mode, GithubMirrorMode::Auto);
        assert!(migrated.custom_github_mirror.is_empty());
        assert!(
            migrated
                .enabled_presets
                .iter()
                .any(|id| id == "video-ads-shield")
        );
        assert!(
            !migrated.enabled_presets.iter().any(|id| id == "oisd-small"),
            "legacy disabled preset must stay disabled"
        );
        assert!(
            migrated
                .known_presets
                .iter()
                .any(|id| id == "video-ads-shield")
        );

        // Modern v2 snapshot where user explicitly disabled `video-ads-shield`: must stay off!
        let opted_out_json = r#"{"enabled_presets":["adguard-dns"],"known_presets":["adguard-dns","video-ads-shield","anti-ad-cn","oisd-small","stevenblack-hosts","cname-trackers","malware-shield","social-trackers"]}"#;
        let opted_out = parse_persisted_state(opted_out_json);
        assert!(
            !opted_out
                .enabled_presets
                .iter()
                .any(|id| id == "video-ads-shield")
        );
    }

    #[test]
    fn emits_layout_animation_on_every_desktop_window_resize_step() {
        use std::sync::Arc;
        use nsh_core::{
            AttributedText, Core, LayoutAnimation, MountItem, Points, Size, TextEngine,
            TextLayout,
            element::{Environment, Root},
            geometry::size,
        };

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

        // Intermediate shrink steps (crossing Bento 900, staying above Wide 760, crossing Wide 760, shrinking to min 420)
        // must every single time emit LayoutAnimation::default() so live-resize never defers View/Text placement.
        for (idx, w) in [860.0_f32, 800.0, 750.0, 540.0, 420.0].into_iter().enumerate() {
            core.set_viewport(size(Points(w), Points(720.0)));
            let batch = core.commit().unwrap_or_else(|| panic!("resize batch at w={w}"));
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
        use std::sync::Arc;
        use nsh_core::{
            AttributedText, Core, Points, Size, TextEngine, TextLayout,
            element::{Environment, Root},
            geometry::size,
        };
        use crate::state::{AppController, AppTab};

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
            ctrl.active_tab.set(AppTab::Activity);
            ctrl.inspect_domain_text("ads.google.com");
            ctrl.ensure_export_ready();

            assert!(!ctrl.logs.get_untracked().is_empty());
            assert!(!ctrl.top_blocked.get_untracked().is_empty());
            assert!(!ctrl.export_content.get_untracked().is_empty());

            // Enter quiet background mode (window closed to tray / minimized / Cmd+H):
            // UI snapshots are released while the underlying core engine keeps recording.
            ctrl.enter_window_closed_background();
            assert!(!ctrl.window_open.get_untracked());
            assert!(!ctrl.ui_visible.get_untracked());
            assert!(ctrl.logs.get_untracked().is_empty());
            assert!(ctrl.top_blocked.get_untracked().is_empty());
            assert!(ctrl.export_content.get_untracked().is_empty());

            // Blocking core still works in background and tray counter updates via background tick.
            ctrl.inspect_domain_text("doubleclick.net");
            ctrl.refresh_background_tick();
            assert!(ctrl.logs.get_untracked().is_empty());
            assert!(ctrl.tray_blocked_queries.get_untracked() >= 2);

            // Returning to foreground restores the window and repopulates full telemetry immediately.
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
    fn parses_and_compares_github_release_versions() {
        use crate::state::{is_newer_semver, parse_github_release_version};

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

        assert_eq!(parse_github_release_version("<html>404</html>"), None);
    }

    #[test]
    fn migrates_mobile_background_and_lockscreen_defaults_and_formats_all_languages() {
        // Legacy persisted snapshot without mobile background keys must default to silent
        // lock-screen status enabled, silent background keep-alive enabled, and guide visible.
        let legacy = parse_persisted_state(r#"{"protection_enabled":true}"#);
        assert!(legacy.show_status_notification);
        assert!(legacy.background_silent_mode);
        assert!(!legacy.mobile_guide_dismissed);

        // Explicit user overrides must be preserved verbatim.
        let custom = parse_persisted_state(
            r#"{"show_status_notification":false,"background_silent_mode":false,"mobile_guide_dismissed":true}"#,
        );
        assert!(!custom.show_status_notification);
        assert!(!custom.background_silent_mode);
        assert!(custom.mobile_guide_dismissed);

        // Mobile lock-screen / notification-shade status copy & OEM tips must cover all 5 locales.
        for lang in [Lang::En, Lang::ZhHans, Lang::ZhHant, Lang::Ja, Lang::Ko] {
            let active_title = lang.mobile_status_notif_title(true, "Cloudflare DoH");
            let paused_title = lang.mobile_status_notif_title(false, "Cloudflare DoH");
            let body = lang.fmt_mobile_status_notif_body(42, "1.8 MB", "412");
            assert!(active_title.contains("Cloudflare DoH"));
            assert!(!paused_title.is_empty());
            assert!(body.contains("42"));
            assert!(body.contains("1.8 MB"));
            assert!(body.contains("412"));
            assert!(!lang.android_status_channel_name().is_empty());
            assert!(!lang.android_status_channel_desc().is_empty());
            assert!(!lang.mobile_bg_guide_title().is_empty());
            assert!(!lang.mobile_oem_keepalive_tip(false).is_empty());
            assert!(!lang.mobile_oem_keepalive_tip(true).is_empty());
            assert!(!lang.android_private_dns_title().is_empty());
            assert!(
                lang.fmt_android_private_dns_desc("dns.google")
                    .contains("dns.google")
            );
            assert!(!lang.btn_open_network_settings().is_empty());
            assert!(!lang.android_vpn_permission_denied_reason().is_empty());
            assert!(!lang.toast_android_private_dns_hint().is_empty());
            assert!(!lang.upstream_subtitle("dnspod-doh", "fallback").is_empty());
        }
    }

    #[test]
    fn blocks_real_world_hongguo_pangle_httpdns_without_breaking_playback_and_defaults_china_dns() {
        use adshield_dns::{UPSTREAM_PRESETS, upstream_preset_by_id};
        use adshield_filter::{BUILTIN_PRESETS, DnsRecordType};
        use crate::state::default_upstream_id_for_lang;

        let mut builder = FilterEngineBuilder::new();
        for preset in BUILTIN_PRESETS.iter().filter(|p| p.enabled_by_default) {
            builder.add_subscription_list(preset.id, preset.bundled_rules);
        }
        let engine = builder.build().expect("compile default mobile presets");

        for ad_domain in [
            "p4-be-pack-sign.pglstatp-toutiao.com",
            "sf3-fe-tos.pglstatp-toutiao.com",
            "sf6-be-pack.pglstatp-toutiao.com",
            "s3-fe-scm.pglstatp-toutiao.com",
            "gromore-lq.snssdk.com",
            "ad-sdk.snssdk.com",
            "is.snssdk.com",
            "vas.snssdk.com",
            "httpdns.snssdk.com",
            "httpdns.bytedance.com",
            "httpdns.volcengineapi.com",
            "dns.bytedance.com",
            "dm.bytedance.com",
            "toblog.ctobsnssdk.com",
            "tobapplog.ctobsnssdk.com",
            "ad.fqnovel.com",
            "ads5-normal-lq.fqnovel.com",
            "ads6-normal-hl.zijieapi.com",
        ] {
            assert!(
                engine.evaluate(ad_domain, DnsRecordType::A).is_blocked(),
                "expected Hongguo / ByteDance ad/HTTPDNS domain `{ad_domain}` to be blocked"
            );
        }

        for playback_domain in [
            "v3-novelapp.fqnovelvod.com",
            "p3-novel.fqnovelpic.com",
            "reading.snssdk.com",
            "lf3-static.snssdk.com",
        ] {
            assert!(
                !engine.evaluate(playback_domain, DnsRecordType::A).is_blocked(),
                "expected Hongguo playback domain `{playback_domain}` to stay allowed"
            );
        }

        // Mainland China (zh-CN) fresh installs default to AliDNS DoH; global defaults to Cloudflare DoH.
        assert_eq!(default_upstream_id_for_lang(Lang::ZhHans), "alidns-doh");
        assert_eq!(default_upstream_id_for_lang(Lang::En), "cloudflare-doh");
        assert_eq!(default_upstream_id_for_lang(Lang::Ja), "cloudflare-doh");
        assert_eq!(UPSTREAM_PRESETS[0].id, "cloudflare-doh");
        assert!(upstream_preset_by_id("alidns-doh").is_some());
        let dnspod = upstream_preset_by_id("dnspod-doh").expect("dnspod-doh preset");
        assert_eq!(dnspod.endpoint, "https://doh.pub/dns-query");
        assert_eq!(dnspod.bootstrap_ipv4, std::net::Ipv4Addr::new(1, 12, 12, 12));
        assert!(dnspod.bootstrap_ipv6.is_some());
    }

    #[test]
    fn mobile_motion_primitives_respect_tab_direction_accordion_layout_and_reduce_motion() {
        use std::sync::Arc;
        use nsh_core::{
            AttributedText, Core, MountItem, Points, Size, TextEngine, TextLayout,
            element::{Environment, Root},
            geometry::size,
            prelude::*,
        };
        use crate::{
            state::{AppTab, FilterSubTab},
            ui::motion::{
                HeroShieldMotion, active_icon_pop, adaptive_nav_motion, animate_disclosure_layout,
                chevron_rotate, directional_tab_motion,
            },
        };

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

            // Exercise forward/backward mobile directional tabs, press-to-arm shield sequence,
            // and accordion layout animation inside the live reactive engine scope.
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

        // 1. Normal mobile viewport (iOS 390x844): accordion disclosure emits native LayoutAnimation.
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

        // 2. Under OS Reduce Motion (Android 412x915): disclosure suppresses LayoutAnimation cleanly.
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
}
