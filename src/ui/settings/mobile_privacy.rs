//! Mobile (iOS/Android) and Privacy & Legal Settings cards.

use nsh_base::{tab, tabs};
use nsh_core::{geometry::Axis, prelude::*};

use super::danger_action_row;
use crate::{
    state::{AppController, AppTab, CompatibilityMode, CompatibilityStatus, MobileNotifStatusKind},
    ui::{
        icons::{ICON_APPS, ICON_BELL, ICON_BRANCH, ICON_LOCK, ICON_SHIELD, glyph, glyph_reactive},
        motion::DURATION_FEEDBACK_MS,
        protection::android_battery_settings_row,
        theme::{
            FONT_MONO, Leading, PROSE_MAX_WIDTH, Palette, Radius, SegmentPos, Type, action_button,
            badge, card, card_header_accent, chip_button, connected_segment, control_shadows,
            divider, eager_android_scroll_body, inline_field_error, input_action_row,
            is_wide_layout, quiet_danger_button, surface_action_button, text_input, toggle_row,
            toggle_row_compact, tonal_action_button, tone_tile,
        },
    },
};

/// Mobile Silent Background & Status Notification configuration card for Android and iOS:
/// toggles, direct OS permission / battery-whitelist shortcuts, guide restore, and keep-alive tips.
pub(super) fn mobile_background_card(ctrl: AppController) -> impl IntoElement {
    let is_ios = ctrl.platform.is_ios;
    let is_android = ctrl.platform.is_android;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let show_status = ctrl.show_status_notification;
    let silent_bg = ctrl.background_silent_mode;
    let guide_dismissed = ctrl.mobile_guide_dismissed;
    let private_dns = ctrl.private_dns_host;

    let badge_ctrl = ctrl.clone();
    let badge_fg_ctrl = ctrl.clone();
    let badge_bg_ctrl = ctrl.clone();
    let cta_ctrl = ctrl.clone();
    let toggle_status_ctrl = ctrl.clone();
    let toggle_silent_ctrl = ctrl.clone();
    let perm_ctrl = ctrl.clone();
    let battery_ctrl = ctrl.clone();
    let net_ctrl = ctrl.clone();
    let settings_ctrl = ctrl.clone();
    let reopen_ctrl = ctrl.clone();

    card()
        .test_id("mobile-background-settings-card")
        .gap_3()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(card_header_accent(
                    ICON_BELL,
                    move || SharedString::from(language.get().resolve().mobile_bg_card_title()),
                    accent,
                ))
                .child(badge(
                    move || {
                        let lang = language.get().resolve();
                        SharedString::from(match badge_ctrl.mobile_notif_permission_status() {
                            MobileNotifStatusKind::Ready => lang.mobile_bg_badge_granted(),
                            MobileNotifStatusKind::Denied => lang.mobile_bg_badge_denied(),
                            MobileNotifStatusKind::Pending => lang.mobile_bg_badge_pending(),
                        })
                    },
                    move || match badge_fg_ctrl.mobile_notif_permission_status() {
                        MobileNotifStatusKind::Ready => Palette::ALLOWED,
                        MobileNotifStatusKind::Denied => Palette::AMBER,
                        MobileNotifStatusKind::Pending => accent.get().tokens().primary,
                    },
                    move || match badge_bg_ctrl.mobile_notif_permission_status() {
                        MobileNotifStatusKind::Ready => Palette::ALLOWED_SOFT,
                        MobileNotifStatusKind::Denied => Palette::AMBER_SOFT,
                        MobileNotifStatusKind::Pending => accent.get().tokens().soft,
                    },
                )),
        )
        .child(toggle_row(
            move || SharedString::from(language.get().resolve().mobile_toggle_status_notif_title()),
            move || {
                SharedString::from(
                    language
                        .get()
                        .resolve()
                        .mobile_toggle_status_notif_desc(is_ios),
                )
            },
            move || show_status.get(),
            "Toggle Lock-Screen Status Display",
            accent,
            move |_| toggle_status_ctrl.toggle_status_notification(),
        ))
        .child(divider())
        .child(toggle_row(
            move || SharedString::from(language.get().resolve().mobile_toggle_silent_bg_title()),
            move || {
                SharedString::from(
                    language
                        .get()
                        .resolve()
                        .mobile_toggle_silent_bg_desc(is_ios),
                )
            },
            move || silent_bg.get(),
            "Toggle Silent Background Mode",
            accent,
            move |_| toggle_silent_ctrl.toggle_background_silent_mode(),
        ))
        .child(when(
            move || is_android,
            move || android_battery_settings_row(battery_ctrl.clone()),
        ))
        .child(divider())
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(action_button(
                    move || {
                        let lang = language.get().resolve();
                        SharedString::from(match cta_ctrl.mobile_notif_permission_status() {
                            MobileNotifStatusKind::Ready => lang.btn_sync_status_now(),
                            MobileNotifStatusKind::Denied => lang.btn_go_configure(),
                            MobileNotifStatusKind::Pending => lang.btn_authorize_now(),
                        })
                    },
                    "Request Notification Permission",
                    true,
                    accent,
                    move || perm_ctrl.request_mobile_notification_permission(),
                ))
                .child(tonal_action_button(
                    move || SharedString::from(language.get().resolve().btn_app_settings()),
                    "Open Mobile System Settings",
                    accent,
                    move || settings_ctrl.open_mobile_system_settings(),
                ))
                .child(when(
                    move || guide_dismissed.get(),
                    move || {
                        let reopen = reopen_ctrl.clone();
                        action_button(
                            move || SharedString::from(language.get().resolve().btn_reopen_guide()),
                            "Reopen Background Guide",
                            false,
                            accent,
                            move || reopen.reopen_mobile_background_guide(),
                        )
                    },
                )),
        )
        .child(when(
            move || is_android && private_dns.get().is_some(),
            move || {
                let dns_ctrl = net_ctrl.clone();
                view()
                    .test_id("android-private-dns-warning")
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .flex_wrap()
                    .gap_2()
                    .px_3()
                    .py_2()
                    .rounded(px(Radius::INPUT))
                    .border_curve(BorderCurve::Continuous)
                    .bg(Palette::AMBER_SOFT)
                    .border_1()
                    .border_color(Palette::AMBER)
                    .child(
                        view()
                            .flex_1()
                            .min_w(px(180.0))
                            .gap_1()
                            .child(
                                text(move || language.get().resolve().android_private_dns_title())
                                    .text_size(px(Type::LABEL))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(Palette::AMBER),
                            )
                            .child(
                                text(move || {
                                    let host = private_dns.get().unwrap_or_default();
                                    language.get().resolve().fmt_android_private_dns_desc(&host)
                                })
                                .text_size(px(Type::CAPTION))
                                .line_height(px(Leading::CAPTION))
                                .text_pretty()
                                .text_color(Palette::TEXT_SECONDARY),
                            ),
                    )
                    .child(surface_action_button(
                        move || {
                            SharedString::from(language.get().resolve().btn_open_network_settings())
                        },
                        "Open Android Network Settings",
                        accent,
                        move || dns_ctrl.open_android_network_settings(),
                    ))
            },
        ))
        .child(
            tone_tile().px_3().py_2().child(
                text(move || language.get().resolve().mobile_oem_keepalive_tip(is_ios))
                    .max_w(px(PROSE_MAX_WIDTH))
                    .text_size(px(Type::CAPTION))
                    .line_height(px(Leading::CAPTION))
                    .text_pretty()
                    .text_color(Palette::TEXT_SECONDARY),
            ),
        )
}

pub(super) fn android_bypass_card(ctrl: AppController) -> impl IntoElement {
    let pick_ctrl = ctrl.clone();
    let add_ctrl = ctrl.clone();
    let submit_ctrl = ctrl.clone();
    let apps = ctrl.bypassed_apps;
    let accent = ctrl.accent;
    let language = ctrl.language;

    card()
        .gap_3()
        .child(card_header_accent(
            ICON_APPS,
            move || SharedString::from(language.get().resolve().android_bypass_title()),
            accent,
        ))
        .child(
            text(move || language.get().resolve().android_bypass_desc())
                .max_w(px(PROSE_MAX_WIDTH))
                .text_size(px(Type::CAPTION))
                .line_height(px(Leading::CAPTION))
                .text_pretty()
                .text_color(Palette::TEXT_MUTED),
        )
        .child(dynamic(move || {
            let label = language.get().resolve().choose_installed_app();
            let pick = pick_ctrl.clone();
            action_button(label, label, true, accent, move || {
                pick.choose_bypassed_app()
            })
        }))
        .child(
            view()
                .gap_1()
                .child(input_action_row(
                    text_input(
                        ctrl.new_bypass_app,
                        move || language.get().resolve().bypass_pkg_placeholder().to_owned(),
                        "Bypass App Package Input",
                        move |_: &str| submit_ctrl.add_bypassed_app_from_input(),
                    ),
                    tonal_action_button(
                        move || SharedString::from(language.get().resolve().btn_add_app()),
                        "Add Bypassed App",
                        accent,
                        move || add_ctrl.add_bypassed_app_from_input(),
                    ),
                ))
                .child(inline_field_error(ctrl.bypass_input_error)),
        )
        .child(when(
            move || apps.get().is_empty(),
            move || {
                tone_tile().items_center().py_3().child(
                    text(move || language.get().resolve().android_bypass_empty())
                        .text_size(px(Type::LABEL))
                        .line_height(px(Leading::LABEL))
                        .text_center()
                        .text_pretty()
                        .text_color(Palette::TEXT_MUTED),
                )
            },
        ))
        .child(each(
            apps,
            |pkg: &String| pkg.clone(),
            move |pkg_sig, _| {
                let del_ctrl = ctrl.clone();
                let pkg = pkg_sig.get_untracked();
                view()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .px_3()
                    .py_2()
                    .rounded(px(Radius::INPUT))
                    .border_curve(BorderCurve::Continuous)
                    .bg(Palette::TONE)
                    .border_1()
                    .border_color(Palette::TONE_BORDER)
                    .child(
                        view()
                            .flex_1()
                            .min_w(px(0.0))
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(
                                view()
                                    .w(px(26.0))
                                    .h(px(26.0))
                                    .rounded(px(Radius::MICRO))
                                    .border_curve(BorderCurve::Continuous)
                                    .bg(Palette::CARD)
                                    .border_1()
                                    .border_color(Palette::CARD_RING)
                                    .items_center()
                                    .justify_center()
                                    .flex_shrink_0()
                                    .child(glyph(ICON_APPS, 13.0, Palette::TEXT_SECONDARY)),
                            )
                            .child(
                                view().flex_1().min_w(px(0.0)).child(
                                    text(move || pkg_sig.get())
                                        .truncate()
                                        .font_family(FONT_MONO)
                                        .text_size(px(Type::BODY))
                                        .line_height(px(Leading::BODY))
                                        .text_color(Palette::TEXT_PRIMARY),
                                ),
                            ),
                    )
                    .child(quiet_danger_button(
                        move || SharedString::from(language.get().resolve().btn_remove()),
                        format!("Remove bypassed app {pkg}"),
                        accent,
                        move || del_ctrl.remove_bypassed_app(&pkg),
                    ))
            },
        ))
}

pub(super) fn privacy_legal_card(ctrl: AppController) -> impl IntoElement {
    let review_ctrl = ctrl.clone();
    let logging_ctrl = ctrl.clone();
    let clear_ctrl = ctrl.clone();
    let reset_ctrl = ctrl.clone();
    let notices_ctrl = ctrl.clone();
    let consent_accepted = ctrl.privacy_consent_accepted;
    let logging_enabled = ctrl.query_logging_enabled;
    let accent = ctrl.accent;
    let language = ctrl.language;

    card()
        .test_id("privacy-legal-card")
        .gap_3()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(card_header_accent(
                    ICON_LOCK,
                    move || SharedString::from(language.get().resolve().privacy_legal_card_title()),
                    accent,
                ))
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .flex_wrap()
                        .gap_2()
                        .child(badge("Apache-2.0", Palette::TEXT_SECONDARY, Palette::TONE))
                        .child(badge(
                            move || {
                                SharedString::from(
                                    language
                                        .get()
                                        .resolve()
                                        .privacy_consent_badge(consent_accepted.get()),
                                )
                            },
                            move || {
                                if consent_accepted.get() {
                                    Palette::ALLOWED
                                } else {
                                    Palette::TEXT_SECONDARY
                                }
                            },
                            move || {
                                if consent_accepted.get() {
                                    Palette::ALLOWED_SOFT
                                } else {
                                    Palette::TONE
                                }
                            },
                        ))
                        .child(tonal_action_button(
                            move || {
                                SharedString::from(
                                    language.get().resolve().btn_review_privacy_disclosure(),
                                )
                            },
                            "Review Privacy Disclosure",
                            accent,
                            move || review_ctrl.open_privacy_disclosure(),
                        )),
                ),
        )
        .child(divider())
        .child(toggle_row_compact(
            move || SharedString::from(language.get().resolve().query_logging_title()),
            move || logging_enabled.get(),
            "Toggle In-Memory Activity Log",
            accent,
            move |_| logging_ctrl.toggle_query_logging(),
        ))
        .child(divider())
        .child(
            view()
                .rounded(px(Radius::TILE))
                .border_curve(BorderCurve::Continuous)
                .bg(Palette::SURFACE_ALT)
                .border_1()
                .border_color(Palette::BLOCKED_SOFT)
                .p_3()
                .gap_3()
                .child(danger_action_row(
                    move || SharedString::from(language.get().resolve().clear_local_data_title()),
                    move || SharedString::from(language.get().resolve().btn_clear_all_data()),
                    "Clear All Local Data & Logs",
                    accent,
                    move || clear_ctrl.request_clear_all_local_data(),
                ))
                .child(divider())
                .child(danger_action_row(
                    move || SharedString::from(language.get().resolve().restore_defaults_title()),
                    move || SharedString::from(language.get().resolve().btn_reset_defaults()),
                    "Reset All Settings",
                    accent,
                    move || reset_ctrl.request_reset_defaults(),
                )),
        )
        .child(divider())
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(
                    view()
                        .flex_1()
                        .min_w(px(180.0))
                        .gap_1()
                        .child(
                            text(move || language.get().resolve().licenses_title())
                                .text_size(px(Type::LABEL))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(Palette::TEXT_PRIMARY),
                        )
                        .child(
                            text(move || language.get().resolve().licenses_desc())
                                .text_size(px(Type::CAPTION))
                                .line_height(px(Leading::CAPTION))
                                .text_pretty()
                                .text_color(Palette::TEXT_MUTED),
                        ),
                )
                .child(tonal_action_button(
                    move || {
                        SharedString::from(language.get().resolve().btn_view_open_source_notices())
                    },
                    "View Open-Source Notices",
                    accent,
                    move || notices_ctrl.open_open_source_notices(),
                )),
        )
}

fn vpn_mode_tab(
    icon: &'static str,
    label: impl Fn() -> SharedString + 'static,
    accessibility_label: &'static str,
    is_selected: impl Fn() -> bool + Copy + 'static,
    accent: Signal<crate::state::ThemeAccent>,
    on_activate: impl Fn() + 'static,
) -> impl IntoElement {
    tab()
        .selected(is_selected)
        .accessibility_label(Some(accessibility_label.into()))
        .on_press(move || {
            on_activate();
            haptic(Haptic::Selection);
        })
        .cursor_pointer()
        .flex_1()
        .min_w(px(0.0))
        .min_h(px(34.0))
        .px_3()
        .py(px(7.0))
        .rounded_full()
        .flex_row()
        .items_center()
        .justify_center()
        .gap(px(6.0))
        .bg(AdaptiveColor::TRANSPARENT)
        .transition()
        .duration(DURATION_FEEDBACK_MS)
        .ease_bezier(0.16, 1.0, 0.3, 1.0)
        .hover(move |s| {
            s.bg(move || {
                if is_selected() {
                    AdaptiveColor::TRANSPARENT
                } else {
                    Palette::CARD_HOVER
                }
            })
        })
        .active(|s| s.scale(0.97).opacity(0.84))
        .focus_visible(move |s| {
            s.ring(px(2.0))
                .ring_color(move || accent.get().tokens().primary)
        })
        .child(glyph_reactive(
            move || icon,
            13.0,
            move || {
                if is_selected() {
                    accent.get().tokens().primary
                } else {
                    Palette::TEXT_MUTED
                }
            },
        ))
        .child(
            text(label)
                .truncate()
                .text_size(px(Type::LABEL))
                .line_height(px(Leading::LABEL))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || {
                    if is_selected() {
                        Palette::TEXT_PRIMARY
                    } else {
                        Palette::TEXT_SECONDARY
                    }
                }),
        )
}

fn compat_setup_step_row(step_num: &'static str, body: impl IntoReactive<SharedString>) -> View {
    view()
        .flex_row()
        .items_start()
        .gap_2()
        .child(
            view()
                .w(px(20.0))
                .h(px(20.0))
                .rounded_full()
                .bg(Palette::CARD)
                .border_1()
                .border_color(Palette::CARD_RING)
                .flex_shrink_0()
                .items_center()
                .justify_center()
                .child(
                    text(step_num)
                        .text_size(px(Type::MICRO))
                        .font_weight(FontWeight::BOLD)
                        .tabular_nums()
                        .text_color(Palette::TEXT_SECONDARY),
                ),
        )
        .child(
            view().flex_1().min_w(px(0.0)).child(
                text(body)
                    .text_size(px(Type::CAPTION))
                    .line_height(px(Leading::CAPTION))
                    .text_pretty()
                    .text_color(Palette::TEXT_SECONDARY),
            ),
        )
}

fn compat_setup_steps_section(
    ios: bool,
    language: Signal<crate::i18n::AppLanguage>,
    limited: Signal<usize>,
    expanded: Signal<bool>,
) -> View {
    view()
        .gap_2()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    text(move || language.get().resolve().compat_setup_heading())
                        .text_size(px(Type::LABEL))
                        .line_height(px(Leading::LABEL))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(Palette::TEXT_SECONDARY),
                )
                .child(chip_button(
                    move || {
                        SharedString::from(
                            language.get().resolve().compat_setup_toggle(expanded.get()),
                        )
                    },
                    "Toggle VPN Setup Steps",
                    move || expanded.set(!expanded.get_untracked()),
                )),
        )
        .child(when(
            move || expanded.get(),
            move || {
                tone_tile()
                    .gap_2()
                    .child(compat_setup_step_row("1", move || {
                        SharedString::from(language.get().resolve().compat_step1(ios))
                    }))
                    .child(compat_setup_step_row("2", move || {
                        SharedString::from(language.get().resolve().compat_step2())
                    }))
                    .child(compat_setup_step_row("3", move || {
                        SharedString::from(language.get().resolve().compat_step3())
                    }))
                    .child(when(
                        move || limited.get() > 0,
                        move || {
                            text(move || language.get().resolve().compat_limited(limited.get()))
                                .text_size(px(Type::CAPTION))
                                .line_height(px(Leading::CAPTION))
                                .text_pretty()
                                .text_color(Palette::TEXT_MUTED)
                        },
                    ))
            },
        ))
}

fn compat_preview_section(
    ctrl: AppController,
    ios: bool,
    preview_open: Signal<bool>,
    preview_yaml: Signal<bool>,
) -> View {
    let language = ctrl.language;
    let accent = ctrl.accent;

    view()
        .gap_2()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(chip_button(
                    move || {
                        SharedString::from(
                            language
                                .get()
                                .resolve()
                                .compat_preview_toggle(preview_open.get()),
                        )
                    },
                    "Toggle Compatibility Config Preview",
                    move || preview_open.set(!preview_open.get_untracked()),
                ))
                .child(when(
                    move || preview_open.get(),
                    move || {
                        view()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .w(px(196.0))
                            .child(connected_segment(
                                None,
                                move || {
                                    SharedString::from(
                                        language.get().resolve().compat_preview_script_tab(ios),
                                    )
                                },
                                "Preview Script Tab",
                                SegmentPos::First,
                                move || !preview_yaml.get(),
                                accent,
                                move || preview_yaml.set(false),
                            ))
                            .child(connected_segment(
                                None,
                                move || {
                                    SharedString::from(
                                        language.get().resolve().compat_preview_yaml_tab(),
                                    )
                                },
                                "Preview YAML Tab",
                                SegmentPos::Last,
                                move || preview_yaml.get(),
                                accent,
                                move || preview_yaml.set(true),
                            ))
                    },
                )),
        )
        .child(when(
            move || preview_open.get(),
            move || {
                let text_ctrl = ctrl.clone();
                view()
                    .test_id("compat-config-preview")
                    .rounded(px(Radius::INPUT))
                    .border_curve(BorderCurve::Continuous)
                    .bg(Palette::SURFACE_ALT)
                    .border_1()
                    .border_color(Palette::TONE_BORDER)
                    .p_3()
                    .child(
                        scroll().max_h(px(140.0)).child(eager_android_scroll_body(
                            view().min_w(px(0.0)).child(
                                text(move || {
                                    if preview_yaml.get() {
                                        text_ctrl.compatibility_preview_yaml().unwrap_or_default()
                                    } else {
                                        text_ctrl.compatibility_preview_script().unwrap_or_default()
                                    }
                                })
                                .font_family(FONT_MONO)
                                .text_size(px(Type::CAPTION))
                                .line_height(px(Leading::MONO))
                                .text_color(Palette::TEXT_PRIMARY),
                            ),
                        )),
                    )
            },
        ))
}

/// Mobile VPN execution-mode selector & compatibility setup workbench (`Local VPN` vs `Use with
/// my VPN`), mounted under `Settings -> This device` so Home keeps a clean Hero status card.
pub(super) fn mobile_vpn_mode_card(ctrl: AppController) -> impl IntoElement {
    let ios = ctrl.platform.is_ios;
    let language = ctrl.language;
    let accent = ctrl.accent;
    let pairing = ctrl.mobile_pairing;
    let status = ctrl.compatibility_status;
    let limited = ctrl.compatibility_limited;
    let compat_err = ctrl.compatibility_error;
    let to_local = ctrl.clone();
    let to_compat = ctrl.clone();
    let port_ctrl = ctrl.clone();
    let copy_script = ctrl.clone();
    let copy_yaml = ctrl.clone();
    let preview_ctrl = ctrl.clone();
    let retry = ctrl.clone();
    let nav_ctrl = ctrl;

    let setup_expanded = signal(false);
    let preview_open = signal(false);
    let preview_yaml = signal(false);

    let selected = move || {
        pairing.with(|p| {
            p.as_ref()
                .is_some_and(|p| p.mode != CompatibilityMode::LocalVpn)
        })
    };
    let paused = move || {
        pairing.with(|p| {
            p.as_ref()
                .is_some_and(|p| p.mode == CompatibilityMode::Paused)
        })
    };

    card()
        .test_id("mobile-vpn-mode-card")
        .gap_3()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(card_header_accent(
                    ICON_BRANCH,
                    move || SharedString::from(language.get().resolve().compat_settings_title()),
                    accent,
                ))
                .child(badge(
                    move || {
                        let lang = language.get().resolve();
                        SharedString::from(if selected() {
                            lang.compat_title()
                        } else {
                            lang.compat_mode_local_short()
                        })
                    },
                    move || {
                        if selected() {
                            accent.get().tokens().primary
                        } else {
                            Palette::TEXT_SECONDARY
                        }
                    },
                    move || {
                        if selected() {
                            accent.get().tokens().soft
                        } else {
                            Palette::TONE
                        }
                    },
                )),
        )
        .child(
            text(move || language.get().resolve().compat_settings_desc())
                .text_size(px(Type::CAPTION))
                .line_height(px(Leading::CAPTION))
                .text_pretty()
                .text_color(Palette::TEXT_MUTED),
        )
        .child(
            tabs()
                .w_full()
                .style_when(is_wide_layout, |s| s.max_w(px(360.0)))
                .test_id("vpn-mode-switcher")
                .orientation(Some(Axis::Horizontal))
                .accessibility_label(Some("VPN Mode".into()))
                .indicator_style(move |s| {
                    s.top(px(3.0))
                        .bottom(px(3.0))
                        .rounded_full()
                        .bg(Palette::SEGMENT_THUMB)
                        .border_1()
                        .border_color(Palette::CARD_RING)
                        .border_t_color(Palette::CARD_TOP_EDGE)
                        .style_with(|st| st.shadow(control_shadows(dark())))
                })
                .relative()
                .flex_row()
                .p(px(3.0))
                .rounded_full()
                .bg(Palette::SEGMENT_TRACK)
                .border_1()
                .border_color(Palette::BORDER)
                .gap(px(2.0))
                .child(vpn_mode_tab(
                    ICON_SHIELD,
                    move || SharedString::from(language.get().resolve().compat_mode_local_short()),
                    "Use local VPN mode",
                    move || !selected(),
                    accent,
                    move || {
                        if selected() {
                            to_local.set_compatibility_mode(CompatibilityMode::LocalVpn);
                        }
                    },
                ))
                .child(vpn_mode_tab(
                    ICON_BRANCH,
                    move || SharedString::from(language.get().resolve().compat_entry()),
                    "Use with my VPN",
                    selected,
                    accent,
                    move || {
                        if !selected() {
                            to_compat.set_compatibility_mode(CompatibilityMode::Sharing);
                        }
                    },
                )),
        )
        .child(when(
            move || compat_err.get().is_some(),
            move || {
                let r = retry.clone();
                view()
                    .gap_2()
                    .child(inline_field_error(compat_err))
                    .child(action_button(
                        move || SharedString::from(language.get().resolve().btn_retry()),
                        "Retry VPN compatibility",
                        false,
                        accent,
                        move || r.restore_compatibility(),
                    ))
            },
        ))
        .child(when(selected, move || {
            let p_ctrl = port_ctrl.clone();
            let n_ctrl = nav_ctrl.clone();
            let s_ctrl = copy_script.clone();
            let y_ctrl = copy_yaml.clone();
            let pv_ctrl = preview_ctrl.clone();
            view()
                .gap_3()
                .child(
                    tone_tile()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .flex_wrap()
                        .gap_2()
                        .child(
                            view()
                                .flex_1()
                                .min_w(px(140.0))
                                .gap_1()
                                .child(
                                    text(move || {
                                        SharedString::from(
                                            language.get().resolve().compat_feed_label(),
                                        )
                                    })
                                    .text_size(px(Type::MICRO))
                                    .text_color(Palette::TEXT_MUTED),
                                )
                                .child(
                                    text(move || {
                                        p_ctrl.compatibility_port().map_or_else(
                                            || "127.0.0.1".to_owned(),
                                            |port| format!("127.0.0.1:{port}"),
                                        )
                                    })
                                    .font_family(FONT_MONO)
                                    .text_size(px(Type::CAPTION))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .tabular_nums()
                                    .text_color(Palette::TEXT_PRIMARY),
                                )
                                .child(
                                    text(move || {
                                        language
                                            .get()
                                            .resolve()
                                            .compat_status(status.get(), paused())
                                    })
                                    .text_size(px(Type::MICRO))
                                    .line_height(px(Leading::CAPTION))
                                    .text_pretty()
                                    .text_color(move || {
                                        if paused() {
                                            Palette::TEXT_MUTED
                                        } else if status.get() == CompatibilityStatus::Fetched {
                                            Palette::ALLOWED
                                        } else if matches!(
                                            status.get(),
                                            CompatibilityStatus::Unavailable
                                                | CompatibilityStatus::MissingLists
                                        ) {
                                            Palette::AMBER
                                        } else {
                                            accent.get().tokens().primary
                                        }
                                    }),
                                ),
                        )
                        .child(surface_action_button(
                            move || {
                                SharedString::from(language.get().resolve().compat_open_setup_cta())
                            },
                            "Open Compatibility Setup",
                            accent,
                            move || {
                                n_ctrl.active_tab.set(AppTab::Protection);
                                haptic(Haptic::Selection);
                            },
                        )),
                )
                .child(
                    view()
                        .flex_row()
                        .flex_wrap()
                        .gap_2()
                        .child(action_button(
                            move || SharedString::from(language.get().resolve().compat_script(ios)),
                            if ios {
                                "Share Clash Mi script"
                            } else {
                                "Copy FlClash script"
                            },
                            true,
                            accent,
                            move || s_ctrl.provide_compatibility_script(),
                        ))
                        .child(tonal_action_button(
                            move || SharedString::from(language.get().resolve().compat_copy_yaml()),
                            "Copy Mihomo YAML",
                            accent,
                            move || y_ctrl.copy_mihomo_yaml(),
                        )),
                )
                .child(compat_setup_steps_section(
                    ios,
                    language,
                    limited,
                    setup_expanded,
                ))
                .child(compat_preview_section(
                    pv_ctrl,
                    ios,
                    preview_open,
                    preview_yaml,
                ))
        }))
}
