//! Simplified FlClash-inspired Protection (Home) tab:
//! 1. Hero `Status` card with unmistakable 10-lobe scalloped one-tap On/Off toggle
//! 2. `Shield activity` 2-column wave sparkline telemetry deck (Blocked + Data Saved)
//! 3. `Auto protection` plain-language summary of active shields + quick link to Rules
//! 4. Collapsible `Rule test & diagnostics` disclosure drawer (collapsed by default)

use nsh_base::button;
use nsh_core::{notifications::NotificationPermission, prelude::*};

use crate::{
    state::{AppController, AppTab, ExportFormat, FilterSubTab},
    ui::{
        icons::{
            ICON_ARROW_DOWN, ICON_ARROW_UP, ICON_BELL, ICON_CHECK, ICON_GAUGE, ICON_PULSE,
            ICON_SEARCH, ICON_SHIELD, PAUSE_SOLID, PLAY_SOLID, SCALLOP_10_BG, WAVE_CURVE_PRIMARY,
            WAVE_CURVE_SOFT, glyph, glyph_reactive, svg_inline,
        },
        motion::{
            DURATION_FEEDBACK_MS, DURATION_STATE_MS, HeroShieldMotion, live_dot_opacity,
            pulse_on_change, reveal_on_mount,
        },
        theme::{
            PAGE_MAX_WIDTH, Palette, Space, action_button, badge, card, card_error_banner,
            card_header, disclosure_button, format_bytes, format_count, inline_field_error,
            is_bento_layout, is_wide_layout, page_scroll_body, text_input, tone_tile,
        },
    },
};

/// Renders the streamlined Protection home tab (1-col < 900pt / 2-col Bento >= 900pt).
pub fn protection_screen(ctrl: AppController) -> impl IntoElement {
    let single_ctrl = ctrl.clone();
    let bento_ctrl = ctrl;

    scroll().flex_1().child(page_scroll_body(
        PAGE_MAX_WIDTH,
        view()
            .gap(px(Space::SECTION))
            .child(when(
                move || !is_bento_layout(),
                move || {
                    view().w_full().items_center().child(
                        view()
                            .w_full()
                            .max_w(px(720.0))
                            .gap(px(Space::SECTION))
                            .child(hero_status_card(single_ctrl.clone()))
                            .child(activity_wave_card(single_ctrl.clone()))
                            .child(protection_overview_card(single_ctrl.clone()))
                            .child(mobile_background_guide_section(single_ctrl.clone()))
                            .child(diagnostics_disclosure(single_ctrl.clone())),
                    )
                },
            ))
            .child(when(is_bento_layout, move || {
                view()
                    .gap(px(Space::SECTION))
                    .child(
                        // Row 1: Hero master switch + Shield activity wave deck (equal height).
                        view()
                            .flex_row()
                            .items_stretch()
                            .gap(px(Space::SECTION))
                            .child(hero_status_card(bento_ctrl.clone()).flex_1().min_w(px(0.0)))
                            .child(activity_wave_card(bento_ctrl.clone()).flex_1().min_w(px(0.0))),
                    )
                    .child(
                        // Row 2: Active shields summary + compact recent activity feed (equal height).
                        view()
                            .flex_row()
                            .items_stretch()
                            .gap(px(Space::SECTION))
                            .child(
                                protection_overview_card(bento_ctrl.clone())
                                    .flex_1()
                                    .min_w(px(0.0)),
                            )
                            .child(
                                recent_queries_preview_card(bento_ctrl.clone())
                                    .flex_1()
                                    .min_w(px(0.0)),
                            ),
                    )
                    .child(mobile_background_guide_section(bento_ctrl.clone()))
                    .child(diagnostics_disclosure(bento_ctrl.clone()))
            })),
    ))
}

/// Compact live queries preview card shown on wide Desktop/Tablet Bento dashboards.
fn recent_queries_preview_card(ctrl: AppController) -> View {
    let logs = ctrl.logs;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let jump_ctrl = ctrl.clone();

    card()
        .gap_3()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(card_header(ICON_PULSE, move || {
                    SharedString::from(language.get().resolve().recent_queries_title())
                }))
                .child(action_button(
                    move || SharedString::from(language.get().resolve().btn_view_all()),
                    "Open Activity Log",
                    false,
                    accent,
                    move || {
                        jump_ctrl.active_tab.set(AppTab::Activity);
                        jump_ctrl.refresh_telemetry();
                    },
                )),
        )
        .child(
            // Fixed-height body container so Row 2 never jumps as DNS queries arrive (0 -> N).
            view()
                .h(px(184.0))
                .child(when(
                    move || logs.get().is_empty(),
                    move || {
                        tone_tile()
                            .flex_1()
                            .items_center()
                            .justify_center()
                            .px_4()
                            .child(
                                text(move || language.get().resolve().recent_queries_empty())
                                    .text_size(px(12.0))
                                    .text_color(Palette::TEXT_MUTED),
                            )
                    },
                ))
                .child(when(
                    move || !logs.get().is_empty(),
                    move || {
                        scroll().flex_1().child(view().gap(px(6.0)).child(each(
                            move || logs.get().into_iter().take(8).collect::<Vec<_>>(),
                            |entry: &adshield_dns::QueryLogEntry| entry.id,
                            move |entry_sig, _| {
                                let initial = entry_sig.get_untracked();
                                let (fg, bg) = if initial.outcome.is_blocked() {
                                    (Palette::BLOCKED, Palette::BLOCKED_SOFT)
                                } else {
                                    (Palette::ALLOWED, Palette::ALLOWED_SOFT)
                                };
                                view()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .gap_2()
                                    .px_3()
                                    .py_2()
                                    .rounded(px(12.0))
                                    .border_curve(BorderCurve::Continuous)
                                    .bg(Palette::TONE)
                                    .child(
                                        view()
                                            .flex_1()
                                            .min_w(px(0.0))
                                            .flex_row()
                                            .items_center()
                                            .gap_2()
                                            .child(
                                                view()
                                                    .w(px(6.0))
                                                    .h(px(6.0))
                                                    .rounded_full()
                                                    .flex_shrink_0()
                                                    .bg(fg),
                                            )
                                            .child(
                                                view().flex_1().min_w(px(0.0)).child(
                                                    text(move || entry_sig.get().domain)
                                                        .truncate()
                                                        .text_size(px(12.0))
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(Palette::TEXT_PRIMARY),
                                                ),
                                            ),
                                    )
                                    .child(
                                        view()
                                            .flex_row()
                                            .items_center()
                                            .gap_2()
                                            .flex_shrink_0()
                                            .child(
                                                text(move || {
                                                    let e = entry_sig.get();
                                                    format!("{} · {} µs", e.record_type, e.latency_us)
                                                })
                                                .text_size(px(11.0))
                                                .tabular_nums()
                                                .text_color(Palette::TEXT_MUTED),
                                            )
                                            .child(badge(
                                                move || {
                                                    SharedString::from(
                                                        language
                                                            .get()
                                                            .resolve()
                                                            .outcome_badge(entry_sig.get().outcome),
                                                    )
                                                },
                                                fg,
                                                bg,
                                            )),
                                    )
                            },
                        )))
                    },
                )),
        )
}

/// Signature FlClash `Status` card with clear plain-language copy and 10-lobe scalloped one-tap switch.
fn hero_status_card(ctrl: AppController) -> View {
    let toggle_ctrl = ctrl.clone();
    let retry_vpn = ctrl.clone();
    let dis_vpn = ctrl.clone();
    let retry_sysproxy = ctrl.clone();
    let dis_sysproxy = ctrl.clone();
    let enabled = ctrl.protection_enabled;
    let engine = ctrl.engine_stats;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let shield_motion = HeroShieldMotion::new(enabled);
    let live_dot_op = live_dot_opacity(enabled);

    view()
        .test_id("hero-status-card")
        .rounded(px(24.0))
        .border_curve(BorderCurve::Continuous)
        .bg(Palette::CARD)
        .border_1()
        .border_color(Palette::CARD_RING)
        .shadow_sm()
        .overflow_hidden()
        .child(
            view()
                .flex_1()
                .flex_row()
                .items_stretch()
                .child(
                    // Left column: status pill, clear headline, friendly 1-line description, and rule summary.
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .p_4()
                        .gap_3()
                        .justify_between()
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .flex_wrap()
                                .gap_2()
                                .child(glyph(ICON_PULSE, 15.0, Palette::TEXT_SECONDARY))
                                .child(
                                    text(move || language.get().resolve().status_card_title())
                                        .text_size(px(13.0))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(Palette::TEXT_PRIMARY),
                                )
                                .child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .gap_1()
                                        .px_2()
                                        .py_1()
                                        .rounded_full()
                                        .bg(move || {
                                            if enabled.get() {
                                                Palette::RUNNING_BG
                                            } else {
                                                Palette::SHIELD_PAUSED_SOFT
                                            }
                                        })
                                        .transition_colors()
                                        .duration(DURATION_STATE_MS)
                                        .ease_bezier(0.16, 1.0, 0.3, 1.0)
                                        .child(
                                            view()
                                                .w(px(6.0))
                                                .h(px(6.0))
                                                .rounded_full()
                                                .bg(move || {
                                                    if enabled.get() {
                                                        Palette::RUNNING_DOT
                                                    } else {
                                                        Palette::SHIELD_PAUSED
                                                    }
                                                })
                                                .transition_colors()
                                                .duration(DURATION_STATE_MS)
                                                .bind_opacity(&live_dot_op),
                                        )
                                        .child(
                                            text(move || {
                                                language.get().resolve().status_pill(enabled.get())
                                            })
                                            .text_size(px(11.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(move || {
                                                if enabled.get() {
                                                    Palette::RUNNING_FG
                                                } else {
                                                    Palette::SHIELD_PAUSED
                                                }
                                            })
                                            .transition_colors()
                                            .duration(DURATION_STATE_MS),
                                        ),
                                ),
                        )
                        .child(
                            view()
                                .min_w(px(0.0))
                                .gap_1()
                                .child(
                                    text(move || {
                                        language.get().resolve().protection_headline(enabled.get())
                                    })
                                    .truncate()
                                    .text_size(px(19.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(Palette::TEXT_PRIMARY),
                                )
                                .child(
                                    text(move || {
                                        language.get().resolve().hero_subtitle(enabled.get())
                                    })
                                    .truncate()
                                    .text_size(px(12.0))
                                    .text_color(Palette::TEXT_MUTED),
                                ),
                        )
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .flex_wrap()
                                .gap_3()
                                .child(
                                    view()
                                        .flex_row()
                                        .items_baseline()
                                        .gap_1()
                                        .child(
                                            text(move || {
                                                language.get().resolve().active_rules_label()
                                            })
                                            .text_size(px(11.0))
                                            .text_color(Palette::TEXT_MUTED),
                                        )
                                        .child(
                                            text(move || {
                                                format_count(engine.get().total_dns_rules())
                                            })
                                            .text_size(px(13.0))
                                            .font_weight(FontWeight::BOLD)
                                            .tabular_nums()
                                            .text_color(Palette::TEXT_PRIMARY),
                                        ),
                                )
                                .child(badge(
                                    move || {
                                        SharedString::from(
                                            language.get().resolve().hero_ready_tag(enabled.get()),
                                        )
                                    },
                                    move || {
                                        if enabled.get() {
                                            accent.get().tokens().primary
                                        } else {
                                            Palette::TEXT_SECONDARY
                                        }
                                    },
                                    move || {
                                        if enabled.get() {
                                            accent.get().tokens().soft
                                        } else {
                                            Palette::TONE
                                        }
                                    },
                                )),
                        ),
                )
                .child(
                    // Right tinted organic accent bay holding the 10-lobe scalloped On/Off switch + action label.
                    view()
                        .w(move || if is_wide_layout() { px(118.0) } else { px(98.0) })
                        .flex_shrink_0()
                        .overflow_hidden()
                        .bg(move || {
                            if enabled.get() {
                                accent.get().tokens().soft
                            } else {
                                Palette::TONE
                            }
                        })
                        .transition_colors()
                        .duration(240.0)
                        .ease_bezier(0.16, 1.0, 0.3, 1.0)
                        .rounded_tl(px(40.0))
                        .rounded_bl(px(40.0))
                        .border_curve(BorderCurve::Continuous)
                        .items_center()
                        .justify_center()
                        .gap_2()
                        .p_3()
                        .child(
                            // Outer button keeps its hit target stationary; inner scalloped seal carries the motion.
                            button()
                                .test_id("hero-shield-toggle")
                                .accessibility_label(Some("Toggle Protection".into()))
                                .on_press(move || toggle_ctrl.toggle_protection())
                                .on_press_down(move || shield_motion.press_down())
                                .on_press_up(move || shield_motion.press_up())
                                .cursor_pointer()
                                .group()
                                .relative()
                                .w(px(72.0))
                                .h(px(72.0))
                                .rounded_full()
                                .items_center()
                                .justify_center()
                                .focus_visible(move |s| {
                                    s.ring(px(2.5))
                                        .ring_color(move || accent.get().tokens().primary)
                                        .ring_offset(px(3.0))
                                })
                                .child(
                                    view()
                                        .absolute()
                                        .w(px(72.0))
                                        .h(px(72.0))
                                        .rounded_full()
                                        .border_2()
                                        .border_color(move || accent.get().tokens().primary)
                                        .pointer_events(PointerEvents::None)
                                        .accessibility_elements_hidden(true)
                                        .bind_scale(&shield_motion.halo_scale)
                                        .bind_opacity(&shield_motion.halo_opacity),
                                )
                                .child(
                                    view()
                                        .absolute()
                                        .w(px(72.0))
                                        .h(px(72.0))
                                        .items_center()
                                        .justify_center()
                                        .bind_scale(&shield_motion.scallop_scale)
                                        .bind_rotate(&shield_motion.scallop_rotate)
                                        .child(
                                            svg_inline(SCALLOP_10_BG)
                                                .w(px(72.0))
                                                .h(px(72.0))
                                                .text_color(move || {
                                                    if enabled.get() {
                                                        accent.get().tokens().primary
                                                    } else {
                                                        Palette::SHIELD_PAUSED
                                                    }
                                                })
                                                .transition_colors()
                                                .duration(220.0)
                                                .ease_bezier(0.16, 1.0, 0.3, 1.0),
                                        ),
                                )
                                .child(
                                    view()
                                        .items_center()
                                        .justify_center()
                                        .bind_scale(&shield_motion.glyph_scale)
                                        .bind_opacity(&shield_motion.glyph_opacity)
                                        .child(glyph_reactive(
                                            move || {
                                                if enabled.get() {
                                                    PAUSE_SOLID
                                                } else {
                                                    PLAY_SOLID
                                                }
                                            },
                                            24.0,
                                            move || {
                                                if enabled.get() {
                                                    accent.get().tokens().on_primary
                                                } else {
                                                    AdaptiveColor::rgb(0xFFFFFF, 0xFFFFFF)
                                                }
                                            },
                                        )),
                                ),
                        )
                        .child(
                            text(move || language.get().resolve().hero_toggle_action(enabled.get()))
                                .truncate()
                                .text_size(px(11.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(move || {
                                    if enabled.get() {
                                        accent.get().tokens().primary
                                    } else {
                                        Palette::TEXT_SECONDARY
                                    }
                                })
                                .transition_colors()
                                .duration(DURATION_STATE_MS),
                        ),
                ),
        )
        .child(when(
            move || ctrl.vpn_error.get().is_some(),
            move || {
                let retry_cb = retry_vpn.clone();
                let dismiss_cb = dis_vpn.clone();
                view().px_4().pb_4().child(card_error_banner(
                    ctrl.vpn_error,
                    move || SharedString::from(language.get().resolve().btn_retry()),
                    move || {
                        if !retry_cb.protection_enabled.get_untracked() {
                            retry_cb.toggle_protection();
                        } else {
                            retry_cb.vpn_error.set(None);
                        }
                    },
                    move || dismiss_cb.vpn_error.set(None),
                    accent,
                ))
            },
        ))
        .child(when(
            move || ctrl.system_proxy_error.get().is_some(),
            move || {
                let retry_cb = retry_sysproxy.clone();
                let dismiss_cb = dis_sysproxy.clone();
                view().px_4().pb_4().child(card_error_banner(
                    ctrl.system_proxy_error,
                    move || SharedString::from(language.get().resolve().btn_retry()),
                    move || retry_cb.retry_desktop_system_proxy(),
                    move || dismiss_cb.system_proxy_error.set(None),
                    accent,
                ))
            },
        ))
}

/// FlClash `Shield activity` 2-subcard telemetry card with subtle wave curves.
fn activity_wave_card(ctrl: AppController) -> View {
    let traffic = ctrl.traffic_stats;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let (blocked_scale, blocked_op) = pulse_on_change(move || traffic.get().blocked_queries);
    let (saved_scale, saved_op) = pulse_on_change(move || traffic.get().estimated_bytes_saved);

    card()
        .gap_3()
        .child(card_header(ICON_GAUGE, move || {
            SharedString::from(language.get().resolve().shield_activity_title())
        }))
        .child(
            view()
                .flex_1()
                .flex_row()
                .items_stretch()
                .gap_3()
                .child(
                    // Left recessed sub-card: Blocked queries + block rate + muted wave curve.
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .rounded(px(18.0))
                        .border_curve(BorderCurve::Continuous)
                        .bg(Palette::TONE)
                        .overflow_hidden()
                        .justify_between()
                        .child(
                            view()
                                .px_3()
                                .pt_3()
                                .pb_1()
                                .gap_1()
                                .child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .gap_1()
                                        .child(glyph(ICON_ARROW_UP, 13.0, Palette::TEXT_MUTED))
                                        .child(
                                            text(move || language.get().resolve().metric_blocked())
                                                .text_size(px(12.0))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(Palette::TEXT_SECONDARY),
                                        ),
                                )
                                .child(
                                    view()
                                        .flex_row()
                                        .items_baseline()
                                        .gap_1()
                                        .bind_scale(&blocked_scale)
                                        .bind_opacity(&blocked_op)
                                        .child(
                                            text(move || traffic.get().blocked_queries.to_string())
                                                .text_size(px(22.0))
                                                .font_weight(FontWeight::BOLD)
                                                .tabular_nums()
                                                .text_color(Palette::TEXT_PRIMARY),
                                        )
                                        .child(
                                            text(move || {
                                                language.get().resolve().metric_reqs_unit()
                                            })
                                            .text_size(px(11.0))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(Palette::TEXT_MUTED),
                                        ),
                                )
                                .child(
                                    text(move || {
                                        let t = traffic.get();
                                        language
                                            .get()
                                            .resolve()
                                            .fmt_block_rate(t.block_rate_percent(), t.total_queries)
                                    })
                                    .text_size(px(11.0))
                                    .tabular_nums()
                                    .text_color(Palette::TEXT_MUTED),
                                ),
                        )
                        .child(
                            svg_inline(WAVE_CURVE_SOFT)
                                .w_full()
                                .h(px(30.0))
                                .text_color(move || accent.get().tokens().series_muted),
                        ),
                )
                .child(
                    // Right recessed sub-card: Data saved + friendly summary + primary wave curve.
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .rounded(px(18.0))
                        .border_curve(BorderCurve::Continuous)
                        .bg(Palette::TONE)
                        .overflow_hidden()
                        .justify_between()
                        .child(
                            view()
                                .px_3()
                                .pt_3()
                                .pb_1()
                                .gap_1()
                                .child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .gap_1()
                                        .child(glyph(ICON_ARROW_DOWN, 13.0, move || {
                                            accent.get().tokens().primary
                                        }))
                                        .child(
                                            text(move || {
                                                language.get().resolve().metric_data_saved()
                                            })
                                            .text_size(px(12.0))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(Palette::TEXT_SECONDARY),
                                        ),
                                )
                                .child(
                                    view()
                                        .bind_scale(&saved_scale)
                                        .bind_opacity(&saved_op)
                                        .child(
                                            text(move || {
                                                format_bytes(traffic.get().estimated_bytes_saved)
                                            })
                                            .text_size(px(22.0))
                                            .font_weight(FontWeight::BOLD)
                                            .tabular_nums()
                                            .text_color(Palette::TEXT_PRIMARY),
                                        ),
                                )
                                .child(
                                    text(move || {
                                        language
                                            .get()
                                            .resolve()
                                            .data_saved_hint(traffic.get().blocked_queries)
                                    })
                                    .text_size(px(11.0))
                                    .text_color(Palette::TEXT_MUTED),
                                ),
                        )
                        .child(
                            svg_inline(WAVE_CURVE_PRIMARY)
                                .w_full()
                                .h(px(30.0))
                                .text_color(move || accent.get().tokens().primary),
                        ),
                ),
        )
}

/// Calm, jargon-free overview of out-of-the-box active protection pillars with a shortcut to Rules.
fn protection_overview_card(ctrl: AppController) -> View {
    let accent = ctrl.accent;
    let language = ctrl.language;
    let enabled = ctrl.protection_enabled;
    let subs = ctrl.subscriptions;
    let platform_os = ctrl.platform.os;
    let is_desktop = ctrl.platform.is_desktop;
    let sys_proxy_addr = ctrl.system_proxy_addr;
    let sys_proxy_active = ctrl.system_proxy_active;
    let chained_upstream = ctrl.chained_upstream_proxy;
    let jump_ctrl = ctrl.clone();

    let ads_active = move || {
        enabled.get()
            && subs.get().iter().any(|r| {
                r.enabled
                    && matches!(
                        r.id.as_str(),
                        "adguard-dns" | "anti-ad-cn" | "stevenblack-hosts"
                    )
            })
    };
    let video_active = move || {
        enabled.get()
            && subs
                .get()
                .iter()
                .any(|r| r.enabled && r.id == "video-ads-shield")
    };
    let privacy_active = move || {
        enabled.get()
            && subs.get().iter().any(|r| {
                r.enabled
                    && matches!(
                        r.id.as_str(),
                        "oisd-small" | "cname-trackers" | "malware-shield" | "social-trackers"
                    )
            })
    };

    card()
        .gap_3()
        .justify_between()
        .child(
            view()
                .gap_3()
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(card_header(ICON_SHIELD, move || {
                            SharedString::from(language.get().resolve().protection_overview_title())
                        }))
                        .child(action_button(
                            move || SharedString::from(language.get().resolve().btn_manage_rules()),
                            "Open Filter Rules",
                            false,
                            accent,
                            move || {
                                jump_ctrl.active_tab.set(AppTab::Filters);
                            },
                        )),
                )
                .child(
                    tone_tile().px_3().py_2().child(
                        text(move || {
                            let lang = language.get().resolve();
                            if is_desktop {
                                if !enabled.get() {
                                    lang.desktop_proxy_paused_note().to_owned()
                                } else if let Some(addr) = sys_proxy_addr.get() {
                                    if sys_proxy_active.get() {
                                        let upstream = chained_upstream.get();
                                        lang.fmt_desktop_proxy_active(&addr, upstream.as_deref())
                                    } else {
                                        lang.fmt_desktop_proxy_manual(&addr)
                                    }
                                } else {
                                    lang.desktop_proxy_starting_note().to_owned()
                                }
                            } else {
                                lang.simple_platform_note(platform_os).to_owned()
                            }
                        })
                        .text_size(px(12.0))
                        .text_color(Palette::TEXT_SECONDARY),
                    ),
                ),
        )
        .child(
            view()
                .gap_1()
                .child(shield_pillar_row(
                    move || SharedString::from(language.get().resolve().shield_pillar_ads()),
                    language,
                    ads_active,
                ))
                .child(shield_pillar_row(
                    move || SharedString::from(language.get().resolve().shield_pillar_video()),
                    language,
                    video_active,
                ))
                .child(shield_pillar_row(
                    move || SharedString::from(language.get().resolve().shield_pillar_privacy()),
                    language,
                    privacy_active,
                )),
        )
}

fn shield_pillar_row(
    label: impl IntoReactive<SharedString>,
    language: Signal<crate::i18n::AppLanguage>,
    active: impl Fn() -> bool + Copy + 'static,
) -> impl IntoElement {
    view()
        .w_full()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_2()
        .px_3()
        .py_2()
        .rounded(px(12.0))
        .border_curve(BorderCurve::Continuous)
        .bg(move || {
            if active() {
                Palette::ALLOWED_SOFT
            } else {
                Palette::TONE
            }
        })
        .transition_colors()
        .duration(DURATION_STATE_MS)
        .child(
            view()
                .flex_1()
                .min_w(px(0.0))
                .flex_row()
                .items_center()
                .gap_2()
                .child(glyph(ICON_CHECK, 13.0, move || {
                    if active() {
                        Palette::ALLOWED
                    } else {
                        Palette::TEXT_MUTED
                    }
                }))
                .child(
                    view().flex_1().min_w(px(0.0)).child(
                        text(label)
                            .truncate()
                            .text_size(px(12.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(move || {
                                if active() {
                                    Palette::ALLOWED
                                } else {
                                    Palette::TEXT_SECONDARY
                                }
                            }),
                    ),
                ),
        )
        .child(badge(
            move || SharedString::from(language.get().resolve().status_pill(active())),
            move || {
                if active() {
                    Palette::ALLOWED
                } else {
                    Palette::TEXT_MUTED
                }
            },
            Palette::CARD,
        ))
}

/// FlClash-inspired Mobile Silent Background & Lock-Screen ("负屏显示") Guided Setup card.
///
/// Shown only on iOS and Android while un-dismissed (always reopenable from Settings) and
/// positioned below `protection_overview_card` so the top Hero & Activity cards never shift.
fn mobile_background_guide_section(ctrl: AppController) -> impl IntoElement {
    let is_mobile = ctrl.is_mobile();
    let is_android = ctrl.platform.is_android;
    let dismissed = ctrl.mobile_guide_dismissed;
    let private_dns = ctrl.private_dns_host;

    when(
        move || is_mobile && (!dismissed.get() || (is_android && private_dns.get().is_some())),
        move || mobile_background_guide_card(ctrl.clone()),
    )
}

fn mobile_background_guide_card(ctrl: AppController) -> impl IntoElement {
    let is_ios = ctrl.platform.is_ios;
    let is_android = ctrl.platform.is_android;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let notif_perm = ctrl.notif_permission;
    let show_status = ctrl.show_status_notification;
    let silent_bg = ctrl.background_silent_mode;
    let battery_ok = ctrl.battery_unrestricted;
    let private_dns = ctrl.private_dns_host;

    let hide_ctrl = ctrl.clone();
    let notif_ctrl = ctrl.clone();
    let battery_ctrl = ctrl.clone();
    let net_ctrl = ctrl.clone();
    let ios_export_ctrl = ctrl.clone();
    let settings_ctrl = ctrl.clone();

    let is_ready = move || {
        let notif_ready = notif_perm.get() == NotificationPermission::Granted && show_status.get();
        if is_android {
            notif_ready && battery_ok.get() == Some(true) && private_dns.get().is_none()
        } else {
            notif_ready && silent_bg.get()
        }
    };

    card()
        .test_id("mobile-background-guide-card")
        .gap_3()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(card_header(ICON_BELL, move || {
                    SharedString::from(language.get().resolve().mobile_bg_guide_title())
                }))
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(badge(
                            move || {
                                let lang = language.get().resolve();
                                SharedString::from(if is_ready() {
                                    lang.mobile_bg_badge_ready()
                                } else {
                                    lang.mobile_bg_badge_setup()
                                })
                            },
                            move || {
                                if is_ready() {
                                    Palette::ALLOWED
                                } else {
                                    accent.get().tokens().primary
                                }
                            },
                            move || {
                                if is_ready() {
                                    Palette::ALLOWED_SOFT
                                } else {
                                    accent.get().tokens().soft
                                }
                            },
                        ))
                        .child(action_button(
                            move || SharedString::from(language.get().resolve().btn_hide_guide()),
                            "Dismiss Background Guide",
                            false,
                            accent,
                            move || hide_ctrl.dismiss_mobile_background_guide(),
                        )),
                ),
        )
        .child(
            text(move || language.get().resolve().mobile_bg_guide_intro(is_ios))
                .text_size(px(12.0))
                .text_color(Palette::TEXT_SECONDARY),
        )
        // Android Strict Private DNS warning (bypasses local VPN DNS interception when enabled)
        .child(when(
            move || is_android && private_dns.get().is_some(),
            move || {
                let dns_ctrl = net_ctrl.clone();
                mobile_guide_step_row(
                    move || SharedString::from(language.get().resolve().android_private_dns_title()),
                    move || {
                        let host = private_dns.get().unwrap_or_default();
                        SharedString::from(
                            language
                                .get()
                                .resolve()
                                .fmt_android_private_dns_desc(&host),
                        )
                    },
                    move || SharedString::from(language.get().resolve().mobile_bg_badge_pending()),
                    || false,
                    || true,
                    move || SharedString::from(language.get().resolve().btn_open_network_settings()),
                    "Open Android Network Settings",
                    accent,
                    move || dns_ctrl.open_android_network_settings(),
                )
            },
        ))
        // Step 1: Lock-Screen & Notification-Shade Live Status ("负屏显示")
        .child(mobile_guide_step_row(
            move || SharedString::from(language.get().resolve().mobile_step_notif_title(is_ios)),
            move || SharedString::from(language.get().resolve().mobile_step_notif_desc(is_ios)),
            move || {
                let lang = language.get().resolve();
                SharedString::from(match (notif_perm.get(), show_status.get()) {
                    (NotificationPermission::Granted, true) => lang.mobile_bg_badge_granted(),
                    (NotificationPermission::Denied, _) => lang.mobile_bg_badge_denied(),
                    _ => lang.mobile_bg_badge_pending(),
                })
            },
            move || notif_perm.get() == NotificationPermission::Granted && show_status.get(),
            move || notif_perm.get() == NotificationPermission::Denied,
            move || {
                let lang = language.get().resolve();
                SharedString::from(match (notif_perm.get(), show_status.get()) {
                    (NotificationPermission::Granted, true) => lang.btn_sync_status_now(),
                    (NotificationPermission::Denied, _) => lang.btn_go_configure(),
                    _ => lang.btn_authorize_now(),
                })
            },
            "Enable Lock-Screen Status",
            accent,
            move || {
                if notif_ctrl.notif_permission.get_untracked() == NotificationPermission::Granted
                    && notif_ctrl.show_status_notification.get_untracked()
                {
                    notif_ctrl.sync_mobile_status_notification(true);
                    notif_ctrl.show_status_toast(
                        notif_ctrl.lang_untracked().toast_status_notif_enabled(),
                    );
                } else {
                    notif_ctrl.request_mobile_notification_permission();
                }
            },
        ))
        // Step 2 (Android): Unrestricted Battery Optimization / Keep-Alive
        .child(when(
            move || is_android,
            move || {
                let bat_ctrl = battery_ctrl.clone();
                mobile_guide_step_row(
                    move || SharedString::from(language.get().resolve().mobile_step_battery_title()),
                    move || SharedString::from(language.get().resolve().mobile_step_battery_desc()),
                    move || {
                        let lang = language.get().resolve();
                        SharedString::from(if battery_ok.get() == Some(true) {
                            lang.mobile_bg_badge_granted()
                        } else {
                            lang.mobile_bg_badge_setup()
                        })
                    },
                    move || battery_ok.get() == Some(true),
                    || false,
                    move || SharedString::from(language.get().resolve().btn_go_configure()),
                    "Configure Battery Whitelist",
                    accent,
                    move || bat_ctrl.request_android_battery_whitelist(),
                )
            },
        ))
        // Step 2 (iOS): System-level silent encrypted DNS profile + Safari Blocker
        .child(when(
            move || is_ios,
            move || {
                let exp_ctrl = ios_export_ctrl.clone();
                mobile_guide_step_row(
                    move || {
                        SharedString::from(language.get().resolve().mobile_step_ios_silent_title())
                    },
                    move || {
                        SharedString::from(language.get().resolve().mobile_step_ios_silent_desc())
                    },
                    move || {
                        let lang = language.get().resolve();
                        SharedString::from(if silent_bg.get() {
                            lang.mobile_bg_badge_granted()
                        } else {
                            lang.mobile_bg_badge_setup()
                        })
                    },
                    move || silent_bg.get(),
                    || false,
                    move || SharedString::from(language.get().resolve().btn_go_configure()),
                    "Open iOS Background Setup",
                    accent,
                    move || {
                        exp_ctrl.select_export_format(ExportFormat::IosMobileConfig);
                        exp_ctrl.filter_subtab.set(FilterSubTab::Export);
                        exp_ctrl.active_tab.set(AppTab::Filters);
                    },
                )
            },
        ))
        // Step 3: System App Settings / Background Refresh shortcut
        .child(mobile_guide_step_row(
            move || SharedString::from(language.get().resolve().mobile_step_settings_title(is_ios)),
            move || SharedString::from(language.get().resolve().mobile_step_settings_desc(is_ios)),
            move || {
                let lang = language.get().resolve();
                SharedString::from(if silent_bg.get() {
                    lang.mobile_bg_badge_ready()
                } else {
                    lang.mobile_bg_badge_setup()
                })
            },
            move || silent_bg.get(),
            || false,
            move || SharedString::from(language.get().resolve().btn_app_settings()),
            "Open System App Settings",
            accent,
            move || settings_ctrl.open_mobile_system_settings(),
        ))
}

#[allow(clippy::too_many_arguments)]
fn mobile_guide_step_row(
    title: impl IntoReactive<SharedString>,
    subtitle: impl IntoReactive<SharedString>,
    status_label: impl IntoReactive<SharedString>,
    is_done: impl Fn() -> bool + Copy + 'static,
    is_warn: impl Fn() -> bool + Copy + 'static,
    cta_label: impl IntoReactive<SharedString>,
    cta_a11y: &'static str,
    accent: Signal<crate::state::ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    tone_tile()
        .gap_2()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(
                            view()
                                .w(px(7.0))
                                .h(px(7.0))
                                .rounded_full()
                                .flex_shrink_0()
                                .bg(move || {
                                    if is_done() {
                                        Palette::RUNNING_DOT
                                    } else if is_warn() {
                                        Palette::AMBER
                                    } else {
                                        accent.get().tokens().primary
                                    }
                                }),
                        )
                        .child(
                            view().flex_1().min_w(px(0.0)).child(
                                text(title)
                                    .truncate()
                                    .text_size(px(13.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(Palette::TEXT_PRIMARY),
                            ),
                        ),
                )
                .child(badge(
                    status_label,
                    move || {
                        if is_done() {
                            Palette::ALLOWED
                        } else if is_warn() {
                            Palette::AMBER
                        } else {
                            accent.get().tokens().primary
                        }
                    },
                    Palette::CARD,
                )),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    view().flex_1().min_w(px(0.0)).child(
                        text(subtitle)
                            .text_size(px(11.0))
                            .text_color(Palette::TEXT_MUTED),
                    ),
                )
                .child(action_button(
                    cta_label,
                    cta_a11y,
                    false,
                    accent,
                    on_press,
                )),
        )
}

/// Progressive-disclosure wrapper hiding developer domain/video diagnostics until requested.
fn diagnostics_disclosure(ctrl: AppController) -> impl IntoElement {
    let show = ctrl.show_diagnostics;
    let language = ctrl.language;
    let accent = ctrl.accent;
    let body_ctrl = ctrl;

    view()
        .gap(px(Space::ITEM))
        .child(disclosure_button(
            ICON_SEARCH,
            move || SharedString::from(language.get().resolve().diagnostics_toggle_title()),
            move || SharedString::from(language.get().resolve().diagnostics_toggle_subtitle()),
            || None,
            "Toggle Rule Diagnostics",
            show,
            accent,
        ))
        .child(when(
            move || show.get(),
            move || {
                let (op, ty) = reveal_on_mount(8.0, 200.0);
                view()
                    .bind_opacity(&op)
                    .bind_translate_y(&ty)
                    .child(domain_inspector_card(body_ctrl.clone()))
            },
        ))
}

/// Compact FlClash recessed domain lookup card with quick chips, built-in video shield
/// real interception test, and instant verdict.
fn domain_inspector_card(ctrl: AppController) -> impl IntoElement {
    let submit_ctrl = ctrl.clone();
    let check_ctrl = ctrl.clone();
    let audit_ctrl = ctrl.clone();
    let chip1 = ctrl.clone();
    let chip2 = ctrl.clone();
    let chip3 = ctrl.clone();
    let chip4 = ctrl.clone();
    let enabled = ctrl.protection_enabled;
    let last_inspection = ctrl.last_inspection;
    let video_audit = ctrl.video_audit_report;
    let accent = ctrl.accent;
    let language = ctrl.language;

    card()
        .gap_3()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(card_header(ICON_SEARCH, move || {
                    SharedString::from(language.get().resolve().rule_inspector_title())
                }))
                .child(action_button(
                    move || SharedString::from(language.get().resolve().btn_video_shield_test()),
                    "Run Video Shield Test",
                    false,
                    accent,
                    move || audit_ctrl.run_video_shield_test(),
                )),
        )
        .child(
            view()
                .gap_1()
                .child(
                    view()
                        .flex_row()
                        .gap_2()
                        .items_center()
                        .child(text_input(
                            ctrl.test_domain_input,
                            move || {
                                language
                                    .get()
                                    .resolve()
                                    .rule_inspector_placeholder()
                                    .to_owned()
                            },
                            "Test Domain Input",
                            move |submitted: &str| submit_ctrl.inspect_domain_text(submitted),
                        ))
                        .child(action_button(
                            move || SharedString::from(language.get().resolve().btn_check()),
                            "Check Domain",
                            true,
                            accent,
                            move || check_ctrl.inspect_current_input(),
                        )),
                )
                .child(inline_field_error(ctrl.domain_input_error)),
        )
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(quick_chip("ads.google.com", move || {
                    chip1.inspect_domain_text("ads.google.com");
                }))
                .child(quick_chip("pangle-global.com", move || {
                    chip2.inspect_domain_text("pangle-global.com");
                }))
                .child(quick_chip("p3-ad-sign.byteimg.com", move || {
                    chip3.inspect_domain_text("p3-ad-sign.byteimg.com");
                }))
                .child(quick_chip("example.com", move || {
                    chip4.inspect_domain_text("example.com");
                })),
        )
        .child(when(
            move || last_inspection.get().is_some(),
            move || {
                let (enter_op, enter_ty) = reveal_on_mount(6.0, 180.0);
                let (upd_scale, upd_op) = pulse_on_change(move || {
                    last_inspection
                        .get()
                        .map(|r| (r.domain, r.outcome, r.matched_rule))
                });
                view()
                    .bind_opacity(&enter_op)
                    .bind_translate_y(&enter_ty)
                    .child(
                        tone_tile()
                            .gap_2()
                            .bg(move || {
                                if last_inspection
                                    .get()
                                    .is_some_and(|r| r.outcome.is_blocked())
                                {
                                    Palette::BLOCKED_SOFT
                                } else {
                                    Palette::ALLOWED_SOFT
                                }
                            })
                            .transition_colors()
                            .duration(DURATION_STATE_MS)
                            .ease_bezier(0.16, 1.0, 0.3, 1.0)
                            .bind_scale(&upd_scale)
                            .bind_opacity(&upd_op)
                            .child(
                                view()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .gap_2()
                                    .child(
                                        view().flex_1().min_w(px(0.0)).child(
                                            text(move || {
                                                last_inspection
                                                    .get()
                                                    .map_or_else(String::new, |r| r.domain)
                                            })
                                            .truncate()
                                            .text_size(px(14.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(Palette::TEXT_PRIMARY),
                                        ),
                                    )
                                    .child(badge(
                                        move || {
                                            let lang = language.get().resolve();
                                            SharedString::from(
                                                last_inspection.get().map_or("—", |r| {
                                                    lang.outcome_badge(r.outcome)
                                                }),
                                            )
                                        },
                                        move || {
                                            if last_inspection
                                                .get()
                                                .is_some_and(|r| r.outcome.is_blocked())
                                            {
                                                Palette::BLOCKED
                                            } else {
                                                Palette::ALLOWED
                                            }
                                        },
                                        Palette::CARD,
                                    )),
                            )
                            .child(
                                text(move || {
                                    let lang = language.get().resolve();
                                    let active = enabled.get();
                                    last_inspection.get().map_or_else(String::new, |r| {
                                        lang.fmt_inspection_detail(
                                            active,
                                            r.matched_rule.as_deref(),
                                            r.list_id.as_deref(),
                                            r.latency_us,
                                        )
                                    })
                                })
                                .text_size(px(11.0))
                                .tabular_nums()
                                .text_color(Palette::TEXT_SECONDARY),
                            ),
                    )
            },
        ))
        .child(when(
            move || video_audit.get().is_some(),
            move || {
                let (enter_op, enter_ty) = reveal_on_mount(8.0, 200.0);
                let (upd_scale, upd_op) = pulse_on_change(move || {
                    video_audit.get().map(|r| {
                        (
                            r.platforms_passed,
                            r.total_ads_blocked,
                            r.total_playback_allowed,
                        )
                    })
                });
                view()
                    .bind_opacity(&enter_op)
                    .bind_translate_y(&enter_ty)
                    .child(
                        tone_tile()
                            .gap_2()
                            .bg(move || {
                                if video_audit.get().is_some_and(|r| r.all_passed()) {
                                    Palette::ALLOWED_SOFT
                                } else {
                                    Palette::AMBER_SOFT
                                }
                            })
                            .transition_colors()
                            .duration(DURATION_STATE_MS)
                            .ease_bezier(0.16, 1.0, 0.3, 1.0)
                            .bind_scale(&upd_scale)
                            .bind_opacity(&upd_op)
                            .child(
                                view()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .gap_2()
                                    .child(
                                        view().flex_1().min_w(px(0.0)).child(
                                            text(move || {
                                                SharedString::from(
                                                    language.get().resolve().video_audit_title(),
                                                )
                                            })
                                            .text_size(px(13.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(Palette::TEXT_PRIMARY),
                                        ),
                                    )
                                    .child(badge(
                                        move || {
                                            video_audit.get().map_or_else(
                                                || SharedString::from("—"),
                                                |r| {
                                                    SharedString::from(format!(
                                                        "{}/{}",
                                                        r.platforms_passed,
                                                        r.platforms.len()
                                                    ))
                                                },
                                            )
                                        },
                                        move || {
                                            if video_audit.get().is_some_and(|r| r.all_passed()) {
                                                Palette::ALLOWED
                                            } else {
                                                Palette::AMBER
                                            }
                                        },
                                        Palette::CARD,
                                    )),
                            )
                            .child(
                                text(move || {
                                    let lang = language.get().resolve();
                                    video_audit.get().map_or_else(String::new, |r| {
                                        lang.fmt_video_audit_summary(
                                            r.platforms_passed,
                                            r.platforms.len(),
                                            r.total_ads_blocked,
                                            r.total_ads,
                                            r.total_playback_allowed,
                                            r.total_playback,
                                        )
                                    })
                                })
                                .text_size(px(11.0))
                                .tabular_nums()
                                .text_color(Palette::TEXT_SECONDARY),
                            )
                            .child(view().flex_row().flex_wrap().gap_1().child(each(
                                move || video_audit.get().map_or_else(Vec::new, |r| r.platforms),
                                |p: &adshield_filter::VideoPlatformReport| p.platform_id.clone(),
                                move |plat_sig, _| {
                                    badge(
                                        move || {
                                            let p = plat_sig.get();
                                            let lang = language.get().resolve();
                                            let name = lang.video_platform_name(
                                                &p.platform_id,
                                                &p.platform_name,
                                            );
                                            SharedString::from(lang.fmt_video_audit_badge(
                                                name,
                                                p.ads_blocked,
                                                p.ads_total,
                                                p.playback_allowed,
                                                p.playback_total,
                                            ))
                                        },
                                        move || {
                                            if plat_sig.get().passed {
                                                Palette::ALLOWED
                                            } else {
                                                Palette::BLOCKED
                                            }
                                        },
                                        Palette::CARD,
                                    )
                                },
                            ))),
                    )
            },
        ))
}

fn quick_chip(domain: &'static str, on_press: impl Fn() + 'static) -> impl IntoElement {
    button()
        .accessibility_label(Some(format!("Quick test {domain}").into()))
        .on_press(on_press)
        .cursor_pointer()
        .min_h(px(32.0))
        .hit_slop(EdgeInsets::all(px(6.0)))
        .px_3()
        .py_1()
        .rounded_full()
        .bg(Palette::TONE)
        .transition()
        .duration(DURATION_FEEDBACK_MS)
        .ease_bezier(0.16, 1.0, 0.3, 1.0)
        .hover(|s| s.bg(Palette::TONE_HOVER))
        .active(|s| s.scale(0.94).opacity(0.82))
        .focus_visible(|s| {
            s.ring(px(2.0))
                .ring_color(Palette::TEXT_SECONDARY)
                .ring_offset(px(1.5))
        })
        .child(
            text(domain)
                .text_size(px(11.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(Palette::TEXT_SECONDARY),
        )
}
