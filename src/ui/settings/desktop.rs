//! Desktop-only Settings cards: OS tray/login integration, Layer 2 HTTPS MITM,
//! Stealth Mode & AntiDPI, and Advanced DNS / Filtered Apps / HAR diagnostics.

use nsh_base::button;
use nsh_core::prelude::*;

use crate::{
    state::{AppController, FilteredAppEntry},
    ui::{
        icons::{ICON_DEVICE, ICON_GLOBE, ICON_LOCK, ICON_SHIELD},
        motion::DURATION_FEEDBACK_MS,
        theme::{
            FONT_MONO, Leading, PROSE_MAX_WIDTH, Palette, Radius, Type, action_button, badge, card,
            card_error_banner, card_header, card_header_accent, chip_button, divider,
            inline_field_error, input_action_row, text_input, toggle_row_compact,
            tonal_action_button, tone_tile,
        },
    },
};

/// Clean Desktop integration card (macOS / Windows / Linux): Launch at Login.
pub(super) fn desktop_integration_card(ctrl: AppController) -> impl IntoElement {
    let login_sig = ctrl.launch_at_login;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let login_ctrl = ctrl.clone();

    card()
        .gap_3()
        .child(card_header_accent(
            ICON_DEVICE,
            move || SharedString::from(language.get().resolve().desktop_tray_title()),
            accent,
        ))
        .child(toggle_row_compact(
            move || SharedString::from(language.get().resolve().launch_at_login_title()),
            move || login_sig.get(),
            "Toggle Launch at Login",
            accent,
            move |_| login_ctrl.toggle_launch_at_login(),
        ))
        .child({
            let retry_login = ctrl.clone();
            let dis_login = ctrl.clone();
            card_error_banner(
                ctrl.launch_login_error,
                move || SharedString::from(language.get().resolve().btn_retry()),
                move || retry_login.toggle_launch_at_login(),
                move || dis_login.launch_login_error.set(None),
                accent,
            )
        })
}

/// Desktop-only cohesive Advanced Protection card combining Layer 2 HTTPS Filtering,
/// Stealth Mode & AntiDPI, and Advanced DNS / Filtered Apps / HAR diagnostics.
pub(super) fn desktop_advanced_protection_card(ctrl: AppController) -> impl IntoElement {
    let accent = ctrl.accent;
    let language = ctrl.language;
    let mitm_enabled = ctrl.https_mitm_enabled;
    let ca_cert_path = ctrl.https_ca_cert_path;
    let filter_h3 = ctrl.https_filter_http3;
    let strip_ech = ctrl.https_strip_ech;
    let exclusions = ctrl.ssl_exclusions;
    let tier_label = ctrl.runtime_tier().as_str();
    let stealth = ctrl.stealth_enabled;
    let strip_tracking = ctrl.stealth_strip_tracking;
    let dnt_gpc = ctrl.stealth_dnt_gpc;
    let hide_ref = ctrl.stealth_hide_referrer;
    let block_webrtc = ctrl.stealth_block_webrtc;
    let antidpi = ctrl.antidpi_enabled;
    let filter_doh = ctrl.dns_filter_browser_doh;
    let sequoia = ctrl.dns_sequoia_private_relay;
    let fallback_domains = ctrl.dns_fallback_domains;
    let har_enabled = ctrl.har_recording_enabled;
    let apps = ctrl.filtered_apps;

    let toggle_mitm = ctrl.clone();
    let toggle_h3 = ctrl.clone();
    let toggle_ech = ctrl.clone();
    let add_excl_btn = ctrl.clone();
    let add_excl_submit = ctrl.clone();
    let c_master = ctrl.clone();
    let c_track = ctrl.clone();
    let c_dnt = ctrl.clone();
    let c_ref = ctrl.clone();
    let c_rtc = ctrl.clone();
    let c_dpi = ctrl.clone();
    let c_doh = ctrl.clone();
    let c_seq = ctrl.clone();
    let c_sdns_apply = ctrl.clone();
    let c_sdns_submit = ctrl.clone();
    let c_reset_fb = ctrl.clone();
    let c_har = ctrl.clone();
    let c_scan = ctrl.clone();

    card()
        .test_id("desktop-https-mitm-card")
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
                    move || SharedString::from(language.get().resolve().desktop_https_card_title()),
                    accent,
                ))
                .child(badge(tier_label, Palette::TEXT_SECONDARY, Palette::TONE)),
        )
        .child(toggle_row_compact(
            move || SharedString::from(language.get().resolve().desktop_https_toggle_title()),
            move || mitm_enabled.get(),
            "Toggle HTTPS Filtering",
            accent,
            move |_| toggle_mitm.request_toggle_https_mitm(),
        ))
        .child(when(
            move || mitm_enabled.get(),
            move || {
                let h3_ctrl = toggle_h3.clone();
                let ech_ctrl = toggle_ech.clone();
                view()
                    .gap_2()
                    .child(
                        tone_tile()
                            .test_id("https-ca-trust-guide")
                            .bg(Palette::AMBER_SOFT)
                            .border_color(Palette::AMBER)
                            .gap_1()
                            .child(
                                text(move || {
                                    language.get().resolve().desktop_https_ca_guide_title()
                                })
                                .text_size(px(Type::CAPTION))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(Palette::AMBER),
                            )
                            .child(
                                text(move || {
                                    language.get().resolve().desktop_https_ca_guide_body()
                                })
                                .max_w(px(PROSE_MAX_WIDTH))
                                .text_size(px(Type::CAPTION))
                                .line_height(px(Leading::CAPTION))
                                .text_pretty()
                                .text_color(Palette::TEXT_SECONDARY),
                            )
                            .child(when(
                                move || ca_cert_path.get().is_some(),
                                move || {
                                    text(move || {
                                        let p = ca_cert_path.get().unwrap_or_default();
                                        language.get().resolve().desktop_https_ca_file_label(&p)
                                    })
                                    .font_family(FONT_MONO)
                                    .text_size(px(Type::CAPTION))
                                    .line_height(px(Leading::MONO))
                                    .text_color(Palette::TEXT_PRIMARY)
                                },
                            )),
                    )
                    .child(
                        tone_tile()
                            .gap_2()
                            .child(toggle_row_compact(
                                move || {
                                    SharedString::from(
                                        language.get().resolve().desktop_https_h3_title(),
                                    )
                                },
                                move || filter_h3.get(),
                                "Toggle HTTP/3 Filtering",
                                accent,
                                move |_| h3_ctrl.toggle_https_filter_http3(),
                            ))
                            .child(divider())
                            .child(toggle_row_compact(
                                move || {
                                    SharedString::from(
                                        language.get().resolve().desktop_https_ech_title(),
                                    )
                                },
                                move || strip_ech.get(),
                                "Toggle Strip ECH Parameter",
                                accent,
                                move |_| ech_ctrl.toggle_https_strip_ech(),
                            )),
                    )
            },
        ))
        .child(divider())
        .child(
            view()
                .gap_2()
                .child(
                    text(move || language.get().resolve().desktop_ssl_exclusions_title())
                        .text_size(px(Type::LABEL))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(Palette::TEXT_SECONDARY),
                )
                .child(input_action_row(
                    text_input(
                        ctrl.new_ssl_exclusion_input,
                        move || {
                            language
                                .get()
                                .resolve()
                                .desktop_ssl_exclusions_placeholder()
                                .to_owned()
                        },
                        "SSL Exclusion Pattern Input",
                        move |_: &str| add_excl_submit.add_ssl_exclusion_from_input(),
                    ),
                    action_button(
                        move || SharedString::from(language.get().resolve().btn_add()),
                        "Add SSL Exclusion",
                        false,
                        accent,
                        move || add_excl_btn.add_ssl_exclusion_from_input(),
                    ),
                ))
                .child(view().flex_row().flex_wrap().gap_2().child({
                    let excl_ctrl = ctrl.clone();
                    each(
                        exclusions,
                        |pat: &String| pat.clone(),
                        move |pat_sig, _| {
                            let del_ctrl = excl_ctrl.clone();
                            let pat = pat_sig.get_untracked();
                            chip_button(
                                move || SharedString::from(format!("{} ×", pat_sig.get())),
                                format!("Remove SSL exclusion {pat}"),
                                move || del_ctrl.remove_ssl_exclusion(&pat),
                            )
                        },
                    )
                })),
        )
        .child(divider())
        .child(view().pt_1().child(card_header(ICON_SHIELD, move || {
            SharedString::from(language.get().resolve().desktop_stealth_card_title())
        })))
        .child(toggle_row_compact(
            move || SharedString::from(language.get().resolve().desktop_stealth_master_title()),
            move || stealth.get(),
            "Toggle Stealth Mode",
            accent,
            move |_| c_master.toggle_stealth_enabled(),
        ))
        .child(when(
            move || stealth.get(),
            move || {
                let t = c_track.clone();
                let d = c_dnt.clone();
                let r = c_ref.clone();
                let w = c_rtc.clone();
                tone_tile()
                    .gap_2()
                    .child(toggle_row_compact(
                        move || {
                            SharedString::from(
                                language.get().resolve().desktop_stealth_tracking_title(),
                            )
                        },
                        move || strip_tracking.get(),
                        "Toggle Strip Tracking Params",
                        accent,
                        move |_| t.toggle_stealth_strip_tracking(),
                    ))
                    .child(divider())
                    .child(toggle_row_compact(
                        move || {
                            SharedString::from(language.get().resolve().desktop_stealth_dnt_title())
                        },
                        move || dnt_gpc.get(),
                        "Toggle DNT and GPC",
                        accent,
                        move |_| d.toggle_stealth_dnt_gpc(),
                    ))
                    .child(divider())
                    .child(toggle_row_compact(
                        move || {
                            SharedString::from(language.get().resolve().desktop_stealth_ref_title())
                        },
                        move || hide_ref.get(),
                        "Toggle Hide Third-Party Referer",
                        accent,
                        move |_| r.toggle_stealth_hide_referrer(),
                    ))
                    .child(divider())
                    .child(toggle_row_compact(
                        move || {
                            SharedString::from(
                                language.get().resolve().desktop_stealth_webrtc_title(),
                            )
                        },
                        move || block_webrtc.get(),
                        "Toggle Block WebRTC",
                        accent,
                        move |_| w.toggle_stealth_block_webrtc(),
                    ))
            },
        ))
        .child(divider())
        .child(toggle_row_compact(
            move || SharedString::from(language.get().resolve().desktop_antidpi_title()),
            move || antidpi.get(),
            "Toggle AntiDPI",
            accent,
            move |_| c_dpi.toggle_antidpi_enabled(),
        ))
        .child(divider())
        .child(view().pt_1().child(card_header(ICON_GLOBE, move || {
            SharedString::from(language.get().resolve().desktop_adv_dns_card_title())
        })))
        .child(toggle_row_compact(
            move || SharedString::from(language.get().resolve().desktop_doh_intercept_title()),
            move || filter_doh.get(),
            "Toggle Browser DoH Interception",
            accent,
            move |_| c_doh.toggle_dns_filter_browser_doh(),
        ))
        .child(divider())
        .child(toggle_row_compact(
            move || SharedString::from(language.get().resolve().desktop_sequoia_relay_title()),
            move || sequoia.get(),
            "Toggle Sequoia Private Relay Workaround",
            accent,
            move |_| c_seq.toggle_dns_sequoia_private_relay(),
        ))
        .child(divider())
        .child(
            view()
                .gap_1()
                .child(
                    text(move || language.get().resolve().desktop_sdns_label())
                        .text_size(px(Type::LABEL))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(Palette::TEXT_SECONDARY),
                )
                .child(input_action_row(
                    text_input(
                        ctrl.sdns_stamp_input,
                        move || {
                            language
                                .get()
                                .resolve()
                                .desktop_sdns_placeholder()
                                .to_owned()
                        },
                        "Custom SDNS Stamp Input",
                        move |_: &str| c_sdns_submit.apply_sdns_stamp_from_input(),
                    ),
                    action_button(
                        move || SharedString::from(language.get().resolve().btn_apply()),
                        "Apply Custom SDNS Stamp",
                        false,
                        accent,
                        move || c_sdns_apply.apply_sdns_stamp_from_input(),
                    ),
                ))
                .child(inline_field_error(ctrl.sdns_input_error)),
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
                    text(move || {
                        language
                            .get()
                            .resolve()
                            .desktop_fallback_domains_summary(fallback_domains.get().len())
                    })
                    .text_size(px(Type::LABEL))
                    .line_height(px(Leading::LABEL))
                    .tabular_nums()
                    .text_color(Palette::TEXT_SECONDARY),
                )
                .child(action_button(
                    move || SharedString::from(language.get().resolve().btn_reset_fallback()),
                    "Reset Fallback Domains",
                    false,
                    accent,
                    move || c_reset_fb.reset_dns_fallback_domains(),
                )),
        )
        .child(divider())
        .child(toggle_row_compact(
            move || SharedString::from(language.get().resolve().desktop_har_title()),
            move || har_enabled.get(),
            "Toggle HAR Recording",
            accent,
            move |_| c_har.toggle_har_recording(),
        ))
        .child(divider())
        .child(
            view()
                .gap_2()
                .child(
                    view()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            view().flex_1().min_w(px(160.0)).child(
                                text(move || language.get().resolve().desktop_apps_title())
                                    .text_size(px(Type::LABEL))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(Palette::TEXT_SECONDARY),
                            ),
                        )
                        .child(tonal_action_button(
                            move || SharedString::from(language.get().resolve().btn_scan_apps()),
                            "Scan Desktop Applications",
                            accent,
                            move || c_scan.scan_desktop_applications(),
                        )),
                )
                .child(when(
                    ctrl.platform.os == nsh_core::platform::Os::MacOs,
                    move || {
                        text(move || language.get().resolve().desktop_apps_tier1_hint())
                            .max_w(px(PROSE_MAX_WIDTH))
                            .text_size(px(Type::CAPTION))
                            .line_height(px(Leading::CAPTION))
                            .text_pretty()
                            .text_color(Palette::TEXT_SECONDARY)
                    },
                ))
                .child(each(
                    apps,
                    |app: &FilteredAppEntry| app.bundle_id.clone(),
                    move |app_sig, _| {
                        let toggle_app = ctrl.clone();
                        let bid = app_sig.get_untracked().bundle_id;
                        view()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .px_3()
                            .py_2()
                            .rounded(px(Radius::ROW))
                            .border_curve(BorderCurve::Continuous)
                            .bg(Palette::TONE)
                            .border_1()
                            .border_color(Palette::TONE_BORDER)
                            .child(
                                view().flex_1().min_w(px(0.0)).child(
                                    text(move || app_sig.get().display_name)
                                        .truncate()
                                        .text_size(px(Type::LABEL))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(Palette::TEXT_PRIMARY),
                                ),
                            )
                            .child(
                                button()
                                    .accessibility_label(Some(
                                        format!("Toggle filtered app {bid}").into(),
                                    ))
                                    .on_press(move || toggle_app.toggle_filtered_app(&bid))
                                    .cursor_pointer()
                                    .flex_shrink_0()
                                    .min_h(px(34.0))
                                    .hit_slop(EdgeInsets::all(px(6.0)))
                                    .px_3()
                                    .py(px(6.0))
                                    .rounded_full()
                                    .border_1()
                                    .bg(move || {
                                        if app_sig.get().enabled {
                                            accent.get().tokens().soft
                                        } else {
                                            Palette::CARD
                                        }
                                    })
                                    .border_color(move || {
                                        if app_sig.get().enabled {
                                            accent.get().tokens().soft_border
                                        } else {
                                            Palette::BORDER
                                        }
                                    })
                                    .transition()
                                    .duration(DURATION_FEEDBACK_MS)
                                    .hover(|s| s.opacity(0.90))
                                    .active(|s| s.scale(0.95).opacity(0.84))
                                    .focus_visible(move |s| {
                                        s.ring(px(2.0))
                                            .ring_color(move || accent.get().tokens().primary)
                                            .ring_offset(px(1.5))
                                    })
                                    .child(
                                        text(move || {
                                            SharedString::from(
                                                language
                                                    .get()
                                                    .resolve()
                                                    .toggle_on_off(app_sig.get().enabled),
                                            )
                                        })
                                        .text_size(px(Type::LABEL))
                                        .line_height(px(Leading::LABEL))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(
                                            move || {
                                                if app_sig.get().enabled {
                                                    accent.get().tokens().primary
                                                } else {
                                                    Palette::TEXT_SECONDARY
                                                }
                                            },
                                        ),
                                    ),
                            )
                    },
                )),
        )
}
