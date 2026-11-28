//! Mobile (iOS/Android) and Privacy & Legal Settings cards.

use nsh_core::prelude::*;

use super::danger_action_row;
use crate::{
    state::{AppController, AppTab, ExportFormat, FilterSubTab, MobileNotifStatusKind},
    ui::{
        icons::{ICON_APPS, ICON_BELL, ICON_LOCK, ICON_SHIELD},
        theme::{
            FONT_MONO, Leading, PROSE_MAX_WIDTH, Palette, Radius, Type, action_button, badge, card,
            card_header, divider, inline_field_error, input_action_row, text_input, toggle_row,
            tone_tile,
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
    let battery_ok = ctrl.battery_unrestricted;
    let battery_confirmed = ctrl.battery_unrestricted_confirmed;
    let battery_visited = ctrl.battery_setup_visited;
    let private_dns = ctrl.private_dns_host;

    let badge_ctrl = ctrl.clone();
    let badge_fg_ctrl = ctrl.clone();
    let badge_bg_ctrl = ctrl.clone();
    let cta_ctrl = ctrl.clone();
    let toggle_status_ctrl = ctrl.clone();
    let toggle_silent_ctrl = ctrl.clone();
    let perm_ctrl = ctrl.clone();
    let battery_ctrl = ctrl.clone();
    let battery_confirm_ctrl = ctrl.clone();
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
                .child(card_header(ICON_BELL, move || {
                    SharedString::from(language.get().resolve().mobile_bg_card_title())
                }))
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
                .child(when(
                    move || is_android,
                    move || {
                        let bat = battery_ctrl.clone();
                        action_button(
                            move || {
                                SharedString::from(language.get().resolve().btn_battery_whitelist())
                            },
                            "Request Battery Optimization Whitelist",
                            false,
                            accent,
                            move || bat.request_android_battery_whitelist(),
                        )
                    },
                ))
                .child(when(
                    move || {
                        is_android
                            && battery_visited.get()
                            && battery_ok.get() != Some(true)
                            && !battery_confirmed.get()
                    },
                    move || {
                        let confirm = battery_confirm_ctrl.clone();
                        action_button(
                            move || {
                                SharedString::from(
                                    language.get().resolve().btn_confirm_battery_unrestricted(),
                                )
                            },
                            "Confirm Battery Unrestricted In Settings",
                            true,
                            accent,
                            move || confirm.confirm_android_battery_unrestricted(),
                        )
                    },
                ))
                .child(action_button(
                    move || SharedString::from(language.get().resolve().btn_app_settings()),
                    "Open Mobile System Settings",
                    false,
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
                    .child(action_button(
                        move || {
                            SharedString::from(language.get().resolve().btn_open_network_settings())
                        },
                        "Open Android Network Settings",
                        false,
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
    let add_ctrl = ctrl.clone();
    let submit_ctrl = ctrl.clone();
    let apps = ctrl.bypassed_apps;
    let accent = ctrl.accent;
    let language = ctrl.language;

    card()
        .gap_3()
        .child(card_header(ICON_APPS, move || {
            SharedString::from(language.get().resolve().android_bypass_title())
        }))
        .child(
            text(move || language.get().resolve().android_bypass_desc())
                .max_w(px(PROSE_MAX_WIDTH))
                .text_size(px(Type::CAPTION))
                .line_height(px(Leading::CAPTION))
                .text_pretty()
                .text_color(Palette::TEXT_MUTED),
        )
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
                    action_button(
                        move || SharedString::from(language.get().resolve().btn_add_app()),
                        "Add Bypassed App",
                        false,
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
                    .child(
                        view().flex_1().min_w(px(0.0)).child(
                            text(move || pkg_sig.get())
                                .truncate()
                                .font_family(FONT_MONO)
                                .text_size(px(Type::BODY))
                                .line_height(px(Leading::BODY))
                                .text_color(Palette::TEXT_PRIMARY),
                        ),
                    )
                    .child(action_button(
                        move || SharedString::from(language.get().resolve().btn_remove()),
                        format!("Remove bypassed app {pkg}"),
                        false,
                        accent,
                        move || del_ctrl.remove_bypassed_app(&pkg),
                    ))
            },
        ))
}

pub(super) fn ios_integration_card(ctrl: AppController) -> impl IntoElement {
    let jump_safari = ctrl.clone();
    let jump_profile = ctrl.clone();
    let accent = ctrl.accent;
    let language = ctrl.language;

    card()
        .gap_3()
        .child(card_header(ICON_SHIELD, move || {
            SharedString::from(language.get().resolve().ios_integration_title())
        }))
        .child(
            text(move || language.get().resolve().ios_quick_setup_desc())
                .max_w(px(PROSE_MAX_WIDTH))
                .text_size(px(Type::LABEL))
                .line_height(px(Leading::LABEL))
                .text_pretty()
                .text_color(Palette::TEXT_MUTED),
        )
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(action_button(
                    "Safari JSON",
                    "Open Safari JSON Export",
                    false,
                    accent,
                    move || {
                        jump_safari.select_export_format(ExportFormat::SafariJson);
                        jump_safari.filter_subtab.set(FilterSubTab::Export);
                        jump_safari.active_tab.set(AppTab::Filters);
                    },
                ))
                .child(action_button(
                    "iOS .mobileconfig",
                    "Open iOS DNS Profile Export",
                    false,
                    accent,
                    move || {
                        jump_profile.select_export_format(ExportFormat::IosMobileConfig);
                        jump_profile.filter_subtab.set(FilterSubTab::Export);
                        jump_profile.active_tab.set(AppTab::Filters);
                    },
                )),
        )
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
                .child(card_header(ICON_LOCK, move || {
                    SharedString::from(language.get().resolve().privacy_legal_card_title())
                }))
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .flex_wrap()
                        .gap_1()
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
                        )),
                ),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(
                    view().flex_1().min_w(px(180.0)).child(
                        text(move || language.get().resolve().privacy_summary_desc())
                            .max_w(px(PROSE_MAX_WIDTH))
                            .text_size(px(Type::LABEL))
                            .line_height(px(Leading::LABEL))
                            .text_pretty()
                            .text_color(Palette::TEXT_SECONDARY),
                    ),
                )
                .child(action_button(
                    move || {
                        SharedString::from(language.get().resolve().btn_review_privacy_disclosure())
                    },
                    "Review Privacy Disclosure",
                    false,
                    accent,
                    move || review_ctrl.open_privacy_disclosure(),
                )),
        )
        .child(divider())
        .child(toggle_row(
            move || SharedString::from(language.get().resolve().query_logging_title()),
            move || SharedString::from(language.get().resolve().query_logging_desc()),
            move || logging_enabled.get(),
            "Toggle In-Memory Activity Log",
            accent,
            move |_| logging_ctrl.toggle_query_logging(),
        ))
        .child(divider())
        .child(danger_action_row(
            move || SharedString::from(language.get().resolve().clear_local_data_title()),
            move || SharedString::from(language.get().resolve().clear_local_data_desc()),
            move || SharedString::from(language.get().resolve().btn_clear_all_data()),
            "Clear All Local Data & Logs",
            accent,
            move || clear_ctrl.request_clear_all_local_data(),
        ))
        .child(divider())
        .child(danger_action_row(
            move || SharedString::from(language.get().resolve().restore_defaults_title()),
            move || SharedString::from(language.get().resolve().restore_defaults_desc()),
            move || SharedString::from(language.get().resolve().btn_reset_defaults()),
            "Reset All Settings",
            accent,
            move || reset_ctrl.request_reset_defaults(),
        ))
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
                .child(action_button(
                    move || {
                        SharedString::from(
                            language.get().resolve().btn_view_open_source_notices(),
                        )
                    },
                    "View Open-Source Notices",
                    false,
                    accent,
                    move || notices_ctrl.open_open_source_notices(),
                )),
        )
}
