//! Protection (Home) tab:
//! 1. Hero `Status` card with 10-lobe scalloped one-tap On/Off toggle
//! 2. `Shield activity` 2-column wave sparkline telemetry deck (Blocked + Data Saved)
//! 3. `Auto protection` plain-language summary of active privacy shields + quick link to Rules
//! 4. Collapsible `Rule test & diagnostics` disclosure drawer (collapsed by default)

use std::f32::consts::TAU;

use nsh_base::button;
use nsh_core::{
    TouchEvent, TouchPhase,
    canvas::{CanvasGradient, CanvasOp, FillRule, LineCap, LineJoin, Num, PathOp},
    prelude::*,
};

use crate::{
    state::{
        AppController, AppTab, CompatibilityMode, ExportFormat, FilterSubTab,
        MobileNotifStatusKind, QueryLogEntry, TELEMETRY_WAVE_BUCKETS, can_quick_override_domain,
    },
    ui::{
        icons::{
            ICON_BELL, ICON_CHECK, ICON_GAUGE, ICON_PULSE, ICON_REFRESH, ICON_SEARCH, ICON_SHIELD,
            PAUSE_SOLID, PLAY_SOLID, SCALLOP_10_BG, glyph, glyph_reactive, svg_inline,
        },
        motion::{
            DURATION_STATE_MS, HeroFieldMotion, HeroShieldMotion, TelemetryWaveMotion,
            live_dot_opacity, pulse_on_change, reveal_on_mount,
        },
        theme::{
            Leading, PAGE_MAX_WIDTH, PROSE_MAX_WIDTH, Palette, Radius, Space, Tracking, Type,
            action_button, action_button_busy, badge, canvas_color, card, card_error_banner,
            card_header, chip_button, disclosure_button, divider, format_bytes, format_count,
            inline_field_error, input_action_row, is_bento_layout, is_large_text, is_ultra_narrow,
            is_wide_layout, page_scroll_body, text_input, tone_tile,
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
                            .child(getting_started_section(single_ctrl.clone()))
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
                            .child(
                                activity_wave_card(bento_ctrl.clone())
                                    .flex_1()
                                    .min_w(px(0.0)),
                            ),
                    )
                    .child(getting_started_section(bento_ctrl.clone()))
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
                                    .text_size(px(Type::LABEL))
                                    .line_height(px(Leading::LABEL))
                                    .text_center()
                                    .text_pretty()
                                    .text_color(Palette::TEXT_MUTED),
                            )
                    },
                ))
                .child(when(
                    move || !logs.get().is_empty(),
                    move || {
                        scroll().flex_1().child(view().gap(px(6.0)).child(each(
                            move || logs.get().into_iter().take(8).collect::<Vec<_>>(),
                            |entry: &QueryLogEntry| entry.id,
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
                                    .rounded(px(Radius::ROW))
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
                                                        .text_size(px(Type::LABEL))
                                                        .line_height(px(Leading::LABEL))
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
                                                    format!(
                                                        "{} · {} µs",
                                                        e.record_type, e.latency_us
                                                    )
                                                })
                                                .text_size(px(Type::CAPTION))
                                                .line_height(px(Leading::CAPTION))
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

fn hero_status_card(ctrl: AppController) -> View {
    if !ctrl.is_mobile() {
        return vpn_status_card(ctrl);
    }
    let normal = ctrl.clone();
    let alternative = ctrl.clone();
    let enter = ctrl.clone();
    let enabled = ctrl.protection_enabled;
    let pending = ctrl.ios_requested;
    let language = ctrl.language;
    let accent = ctrl.accent;
    let pairing = ctrl.mobile_pairing;
    let selected = move || {
        pairing.with(|p| {
            p.as_ref()
                .is_some_and(|p| p.mode != CompatibilityMode::LocalVpn)
        })
    };
    view()
        .gap_2()
        .child(when(
            move || !selected(),
            move || vpn_status_card(normal.clone()),
        ))
        .child(when(selected, move || {
            compatibility_card(alternative.clone())
        }))
        .child(when(
            move || !selected() && !enabled.get() && pending.get().is_none(),
            move || {
                let ctrl = enter.clone();
                let error = ctrl.compatibility_error;
                view()
                    .gap_2()
                    .child(action_button(
                        move || SharedString::from(language.get().resolve().compat_entry()),
                        "Use with my VPN",
                        false,
                        accent,
                        move || ctrl.set_compatibility_mode(CompatibilityMode::Sharing),
                    ))
                    .child(inline_field_error(error))
            },
        ))
}

fn compatibility_card(ctrl: AppController) -> View {
    let ios = ctrl.platform.is_ios;
    let language = ctrl.language;
    let accent = ctrl.accent;
    let pairing = ctrl.mobile_pairing;
    let status = ctrl.compatibility_status;
    let limited = ctrl.compatibility_limited;
    let error = ctrl.compatibility_error;
    let paused = move || {
        pairing.with(|p| {
            p.as_ref()
                .is_some_and(|p| p.mode == CompatibilityMode::Paused)
        })
    };
    let toggle = ctrl.clone();
    let copy_script = ctrl.clone();
    let copy_yaml = ctrl.clone();
    let retry = ctrl.clone();
    card()
        .test_id("vpn-compatibility-card")
        .gap_3()
        .child(card_header(ICON_SHIELD, move || {
            SharedString::from(language.get().resolve().compat_title())
        }))
        .child(
            text(move || {
                language
                    .get()
                    .resolve()
                    .compat_status(status.get(), paused())
            })
            .text_size(px(Type::BODY))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(Palette::TEXT_PRIMARY),
        )
        .child(
            text(move || language.get().resolve().compat_setup(ios))
                .text_size(px(Type::LABEL))
                .text_pretty()
                .text_color(Palette::TEXT_SECONDARY),
        )
        .child(when(
            move || limited.get() > 0,
            move || {
                text(move || language.get().resolve().compat_limited(limited.get()))
                    .text_size(px(Type::CAPTION))
                    .text_pretty()
                    .text_color(Palette::TEXT_SECONDARY)
            },
        ))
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
                    move || copy_script.provide_compatibility_script(),
                ))
                .child(action_button(
                    move || SharedString::from(language.get().resolve().compat_copy_yaml()),
                    "Copy Mihomo YAML",
                    false,
                    accent,
                    move || copy_yaml.copy_mihomo_yaml(),
                )),
        )
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(action_button(
                    move || {
                        SharedString::from(language.get().resolve().hero_toggle_action(!paused()))
                    },
                    "Toggle Protection",
                    false,
                    accent,
                    move || toggle.toggle_protection(),
                ))
                .child(action_button(
                    move || SharedString::from(language.get().resolve().compat_local()),
                    "Use local VPN mode",
                    false,
                    accent,
                    move || ctrl.set_compatibility_mode(CompatibilityMode::LocalVpn),
                )),
        )
        .child(when(
            move || error.get().is_some(),
            move || {
                let retry = retry.clone();
                view()
                    .gap_2()
                    .child(inline_field_error(error))
                    .child(action_button(
                        move || SharedString::from(language.get().resolve().btn_retry()),
                        "Retry VPN compatibility",
                        false,
                        accent,
                        move || retry.restore_compatibility(),
                    ))
            },
        ))
}

/// Hero `Status` card with the local VPN/desktop protection switch.
fn vpn_status_card(ctrl: AppController) -> View {
    let toggle_ctrl = ctrl.clone();
    let retry_vpn = ctrl.clone();
    let dis_vpn = ctrl.clone();
    let retry_sysproxy = ctrl.clone();
    let dis_sysproxy = ctrl.clone();
    let enabled = ctrl.protection_enabled;
    let traffic = ctrl.traffic_stats;
    let engine = ctrl.engine_stats;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let shield_motion = HeroShieldMotion::new(enabled);
    let field_motion = HeroFieldMotion::new(enabled, move || traffic.get().blocked_queries);
    let live_dot_op = live_dot_opacity(enabled);
    let proxy_addr = ctrl.system_proxy_addr;
    let system_proxy_active = ctrl.system_proxy_active;
    let requested = ctrl.ios_requested;
    let status_copy = move || {
        let lang = language.get().resolve();
        let active = enabled.get();
        if let Some(next) = requested.get() {
            (lang.ios_vpn_transition(next), "")
        } else if active && !system_proxy_active.get() && proxy_addr.get().is_some() {
            lang.manual_proxy_status()
        } else {
            (lang.protection_headline(active), lang.hero_subtitle(active))
        }
    };

    view()
        .test_id("hero-status-card")
        .rounded(px(Radius::CARD))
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
                    // Left column: live status pill, clear headline, 1-line description, and rule summary.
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
                                .self_start()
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
                                        let lang = language.get().resolve();
                                        if requested.get().is_some() {
                                            "iOS VPN"
                                        } else {
                                            lang.status_pill(enabled.get())
                                        }
                                    })
                                    .text_size(px(Type::CAPTION))
                                    .line_height(px(Leading::CAPTION))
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
                        )
                        .child(
                            view()
                                .min_w(px(0.0))
                                .gap_1()
                                .child(
                                    text(move || status_copy().0)
                                        .style_when(
                                            move || !is_ultra_narrow() && !is_large_text(),
                                            |s| s.truncate(),
                                        )
                                        .text_size(px(Type::HERO))
                                        .line_height(px(Leading::HERO))
                                        .letter_spacing(px(Tracking::HERO))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(Palette::TEXT_PRIMARY),
                                )
                                .child(
                                    text(move || status_copy().1)
                                        .style_when(
                                            move || !is_ultra_narrow() && !is_large_text(),
                                            |s| s.truncate(),
                                        )
                                        .text_size(px(Type::LABEL))
                                        .line_height(px(Leading::LABEL))
                                        .text_color(Palette::TEXT_MUTED),
                                ),
                        )
                        .child(
                            view()
                                .flex_row()
                                .flex_wrap()
                                .items_baseline()
                                .gap_1()
                                .child(
                                    text(move || language.get().resolve().active_rules_label())
                                        .text_size(px(Type::CAPTION))
                                        .line_height(px(Leading::CAPTION))
                                        .text_color(Palette::TEXT_MUTED),
                                )
                                .child(
                                    text(move || format_count(engine.get().total_dns_rules()))
                                        .text_size(px(Type::BODY))
                                        .line_height(px(Leading::BODY))
                                        .font_weight(FontWeight::BOLD)
                                        .tabular_nums()
                                        .text_color(Palette::TEXT_PRIMARY),
                                ),
                        ),
                )
                .child(
                    // Right tinted organic accent bay holding the 10-lobe scalloped On/Off switch + action label.
                    view()
                        .w(move || {
                            if is_wide_layout() {
                                px(118.0)
                            } else if is_ultra_narrow() {
                                px(88.0)
                            } else {
                                px(98.0)
                            }
                        })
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
                        .rounded_tl(px(Radius::HERO_BAY))
                        .rounded_bl(px(Radius::HERO_BAY))
                        .border_curve(BorderCurve::Continuous)
                        .items_center()
                        .justify_center()
                        .gap_2()
                        .p(move || if is_ultra_narrow() { px(8.0) } else { px(12.0) })
                        .child({
                            let supports_hover = ctrl.platform.is_desktop || ctrl.platform.is_web;
                            // Outer button keeps its hit target stationary; inner scalloped seal carries the motion.
                            button()
                                .test_id("hero-shield-toggle")
                                .accessibility_label(Some("Toggle Protection".into()))
                                .on_press(move || toggle_ctrl.toggle_protection())
                                .on_press_down(move || shield_motion.press_down())
                                .on_press_up(move || shield_motion.press_up())
                                .on_mouse_enter(move |_: &MouseEvent| {
                                    if supports_hover {
                                        shield_motion.hover_enter();
                                    }
                                })
                                .on_mouse_leave(move |_: &MouseEvent| {
                                    if supports_hover {
                                        shield_motion.hover_leave();
                                    }
                                })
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
                                .child(hero_field_canvas(accent, field_motion))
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
                                                    Palette::ON_NEUTRAL
                                                }
                                            },
                                        )),
                                )
                        })
                        .child(
                            text(move || {
                                language.get().resolve().hero_toggle_action(
                                    requested.get().unwrap_or_else(|| enabled.get()),
                                )
                            })
                            .truncate()
                            .text_size(px(Type::CAPTION))
                            .line_height(px(Leading::CAPTION))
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

/// Foreground-gated native canvas drawing concentric sonar + block-intercept pulses
/// centered behind the 10-lobe scalloped hero toggle.
fn hero_field_canvas(
    accent: Signal<crate::state::ThemeAccent>,
    field_motion: HeroFieldMotion,
) -> impl IntoElement {
    const SIZE: f32 = 128.0;
    const CENTER: f32 = 64.0;
    const OFFSET: f32 = (SIZE - 72.0) * 0.5;

    canvas(move || {
        let _ = dark();
        let stroke = canvas_color(accent.get().tokens().primary, 1.0);
        Painter::new()
            .save()
            .global_alpha(&field_motion.ambient_alpha)
            .stroke_style(stroke)
            .line_width(1.5)
            .begin_path()
            .arc(CENTER, CENTER, &field_motion.ambient_radius, 0.0, TAU)
            .stroke()
            .restore()
            .save()
            .global_alpha(&field_motion.intercept_alpha)
            .stroke_style(stroke)
            .line_width(2.0)
            .begin_path()
            .arc(CENTER, CENTER, &field_motion.intercept_radius, 0.0, TAU)
            .stroke()
            .restore()
    })
    .absolute()
    .left(px(-OFFSET))
    .top(px(-OFFSET))
    .w(px(SIZE))
    .h(px(SIZE))
    .pointer_events(PointerEvents::None)
    .accessibility_elements_hidden(true)
}

/// Traces a monotone-safe smooth cubic Bézier path through `(xs[i], ys[i])` using UI-thread
/// animated Y slots so wave peaks morph at 60/120fps without layout thrash.
fn trace_wave_curve(mut painter: Painter, xs: &[f32], ys: &[AnimatedValue]) -> Painter {
    if xs.is_empty() || xs.len() != ys.len() {
        return painter;
    }
    painter = painter.move_to(xs[0], &ys[0]);
    for i in 0..xs.len() - 1 {
        let dx = (xs[i + 1] - xs[i]) * 0.45;
        let cy1 = painter.num(&ys[i]);
        let cy2 = painter.num(&ys[i + 1]);
        painter = painter.op(CanvasOp::Path(PathOp::CubicTo([
            Num::Const(xs[i] + dx),
            cy1,
            Num::Const(xs[i + 1] - dx),
            cy2,
            Num::Const(xs[i + 1]),
            cy2,
        ])));
    }
    painter
}

/// `Shield activity` 2-column telemetry strip paired with an interactive 60fps Canvas sparkline.
fn activity_wave_card(ctrl: AppController) -> View {
    const WAVE_PAD_X: f32 = 6.0;
    const WAVE_TOP_PAD: f32 = 8.0;
    const WAVE_USABLE_H: f32 = 56.0;
    const WAVE_CANVAS_H: f32 = 72.0;

    let traffic = ctrl.traffic_stats;
    let wave = ctrl.telemetry_wave;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let (blocked_scale, blocked_op) = pulse_on_change(move || traffic.get().blocked_queries);
    let (saved_scale, saved_op) = pulse_on_change(move || traffic.get().estimated_bytes_saved);
    let wave_motion = TelemetryWaveMotion::new(wave, WAVE_TOP_PAD, WAVE_USABLE_H);
    let canvas_width = signal(280.0f32);

    let scrub_idx = wave_motion.active_scrub_idx;
    let header_status = view()
        .flex_shrink_0()
        .child(when(
            move || scrub_idx.get().is_some() && wave.get().has_activity(),
            move || {
                badge(
                    move || {
                        let idx = scrub_idx
                            .get()
                            .unwrap_or(TELEMETRY_WAVE_BUCKETS - 1)
                            .min(TELEMETRY_WAVE_BUCKETS - 1);
                        let b = wave.get().buckets[idx];
                        SharedString::from(
                            language
                                .get()
                                .resolve()
                                .fmt_telemetry_bucket(b.blocked, b.allowed),
                        )
                    },
                    move || accent.get().tokens().primary,
                    move || accent.get().tokens().soft,
                )
            },
        ))
        .child(when(
            move || scrub_idx.get().is_none() && wave.get().has_activity(),
            move || {
                view()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .child(
                                view()
                                    .w(px(6.0))
                                    .h(px(6.0))
                                    .rounded_full()
                                    .bg(move || accent.get().tokens().primary),
                            )
                            .child(
                                text(move || language.get().resolve().telemetry_legend_blocked())
                                    .text_size(px(Type::CAPTION))
                                    .text_color(Palette::TEXT_MUTED),
                            ),
                    )
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .child(
                                view()
                                    .w(px(6.0))
                                    .h(px(6.0))
                                    .rounded_full()
                                    .bg(move || accent.get().tokens().series_muted),
                            )
                            .child(
                                text(move || language.get().resolve().telemetry_legend_allowed())
                                    .text_size(px(Type::CAPTION))
                                    .text_color(Palette::TEXT_MUTED),
                            ),
                    )
            },
        ))
        .child(when(
            move || !wave.get().has_activity(),
            move || {
                text(move || language.get().resolve().telemetry_wave_idle())
                    .text_size(px(Type::CAPTION))
                    .text_color(Palette::TEXT_MUTED)
            },
        ));

    let wave_canvas = view()
        .w_full()
        .h(px(WAVE_CANVAS_H))
        .on_layout(move |bounds: &Bounds<Points>| {
            let w = bounds.size.width.0.max(80.0);
            if (canvas_width.get_untracked() - w).abs() > 0.5 {
                canvas_width.set(w);
            }
        })
        .on_mouse_move(move |ev: &MouseEvent| {
            if wave.get_untracked().has_activity() {
                wave_motion.scrub_at(ev.position.x.0, canvas_width.get_untracked(), WAVE_PAD_X);
            }
        })
        .on_mouse_leave(move |_: &MouseEvent| {
            wave_motion.clear_scrub();
        })
        .on_touch(move |ev: &TouchEvent| {
            if !wave.get_untracked().has_activity() {
                return;
            }
            match ev.phase {
                TouchPhase::Start | TouchPhase::Move => {
                    if let Some(pt) = ev.points.iter().find(|p| p.changed).or(ev.points.first()) {
                        wave_motion.scrub_at(
                            pt.location.x.0,
                            canvas_width.get_untracked(),
                            WAVE_PAD_X,
                        );
                    }
                }
                TouchPhase::End | TouchPhase::Cancel => wave_motion.clear_scrub(),
            }
        })
        .child(
            canvas(move || {
                let _ = dark();
                let w = canvas_width.get().max(80.0);
                let baseline = wave_motion.baseline_y();
                let tok = accent.get().tokens();
                let history = wave.get();
                let has_activity = history.has_activity();
                let active_scrub = wave_motion.active_scrub_idx.get();

                let xs: Vec<f32> = (0..TELEMETRY_WAVE_BUCKETS)
                    .map(|i| TelemetryWaveMotion::bucket_x(i, w, WAVE_PAD_X))
                    .collect();
                let x_first = xs[0];
                let x_last = xs[xs.len() - 1];

                let grid_color = canvas_color(Palette::BORDER, 0.45);
                let base_color = canvas_color(Palette::BORDER, 0.80);
                let allowed_stroke = canvas_color(tok.series_muted, 0.85);
                let blocked_stroke = canvas_color(tok.primary, 1.0);
                let reticle_color = canvas_color(Palette::TEXT_MUTED, 0.55);
                let card_center = canvas_color(Palette::CARD, 1.0);

                let allowed_grad = CanvasGradient::linear(
                    point(px(0.0), px(WAVE_TOP_PAD)),
                    point(px(0.0), px(baseline)),
                )
                .add_color_stop(Percentage(0.0), canvas_color(tok.series_muted, 0.14))
                .add_color_stop(Percentage(1.0), canvas_color(tok.series_muted, 0.0));

                let blocked_grad = CanvasGradient::linear(
                    point(px(0.0), px(WAVE_TOP_PAD)),
                    point(px(0.0), px(baseline)),
                )
                .add_color_stop(Percentage(0.0), canvas_color(tok.primary, 0.28))
                .add_color_stop(Percentage(1.0), canvas_color(tok.primary, 0.0));

                let mut p = Painter::new().line_width(1.0).stroke_style(grid_color);
                for frac in [0.25f32, 0.5, 0.75] {
                    let gy = WAVE_TOP_PAD + WAVE_USABLE_H * frac;
                    p = p
                        .begin_path()
                        .move_to(x_first, gy)
                        .line_to(x_last, gy)
                        .stroke();
                }
                p = p
                    .stroke_style(base_color)
                    .begin_path()
                    .move_to(x_first, baseline)
                    .line_to(x_last, baseline)
                    .stroke();

                if !has_activity {
                    return p
                        .stroke_style(canvas_color(tok.primary, 0.28))
                        .line_width(1.5)
                        .line_cap(LineCap::Round)
                        .begin_path()
                        .move_to(x_first, baseline)
                        .line_to(x_last, baseline)
                        .stroke();
                }

                // Allowed baseline series (soft area + stroke).
                p = p.begin_path();
                p = trace_wave_curve(p, &xs, &wave_motion.allowed_y);
                p = p
                    .line_to(x_last, baseline)
                    .line_to(x_first, baseline)
                    .close_path()
                    .fill_style(allowed_grad)
                    .fill_with(FillRule::NonZero);

                p = p
                    .stroke_style(allowed_stroke)
                    .line_width(1.6)
                    .line_cap(LineCap::Round)
                    .line_join(LineJoin::Round)
                    .begin_path();
                p = trace_wave_curve(p, &xs, &wave_motion.allowed_y);
                p = p.stroke();

                // Blocked hero series (gradient area + crisp primary curve).
                p = p.begin_path();
                p = trace_wave_curve(p, &xs, &wave_motion.blocked_y);
                p = p
                    .line_to(x_last, baseline)
                    .line_to(x_first, baseline)
                    .close_path()
                    .fill_style(blocked_grad)
                    .fill_with(FillRule::NonZero);

                p = p
                    .stroke_style(blocked_stroke)
                    .line_width(2.2)
                    .line_cap(LineCap::Round)
                    .line_join(LineJoin::Round)
                    .begin_path();
                p = trace_wave_curve(p, &xs, &wave_motion.blocked_y);
                p = p.stroke();

                // Live tip beacon on the latest bucket.
                let last_idx = TELEMETRY_WAVE_BUCKETS - 1;
                p = p
                    .fill_style(canvas_color(tok.primary, 0.22))
                    .begin_path()
                    .arc(x_last, &wave_motion.blocked_y[last_idx], 5.5, 0.0, TAU)
                    .fill()
                    .fill_style(blocked_stroke)
                    .begin_path()
                    .arc(x_last, &wave_motion.blocked_y[last_idx], 2.8, 0.0, TAU)
                    .fill();

                // Interactive scrub reticle + node anchors.
                if let Some(idx) = active_scrub {
                    let bx = xs[idx.min(TELEMETRY_WAVE_BUCKETS - 1)];
                    p = p
                        .save()
                        .global_alpha(&wave_motion.scrub_alpha)
                        .stroke_style(reticle_color)
                        .line_width(1.0)
                        .begin_path()
                        .move_to(&wave_motion.scrub_x, WAVE_TOP_PAD - 2.0)
                        .line_to(&wave_motion.scrub_x, baseline + 2.0)
                        .stroke()
                        .fill_style(card_center)
                        .stroke_style(allowed_stroke)
                        .line_width(1.8)
                        .begin_path()
                        .arc(bx, &wave_motion.allowed_y[idx], 3.5, 0.0, TAU)
                        .fill()
                        .stroke()
                        .fill_style(card_center)
                        .stroke_style(blocked_stroke)
                        .line_width(2.2)
                        .begin_path()
                        .arc(bx, &wave_motion.blocked_y[idx], 4.2, 0.0, TAU)
                        .fill()
                        .stroke()
                        .restore();
                }

                p
            })
            .w_full()
            .h_full()
            .accessibility_elements_hidden(true),
        );

    card()
        .gap_3()
        .justify_between()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(card_header(ICON_GAUGE, move || {
                    SharedString::from(language.get().resolve().shield_activity_title())
                }))
                .child(header_status),
        )
        .child(
            view()
                .style_when(
                    move || !(is_ultra_narrow() && is_large_text()),
                    |s| s.flex_row().items_stretch(),
                )
                .gap(move || {
                    if is_ultra_narrow() {
                        px(12.0)
                    } else {
                        px(16.0)
                    }
                })
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .justify_center()
                        .gap_1()
                        .child(
                            text(move || language.get().resolve().metric_blocked())
                                .text_size(px(Type::LABEL))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(Palette::TEXT_SECONDARY),
                        )
                        .child(
                            view()
                                .flex_row()
                                .flex_wrap()
                                .items_baseline()
                                .gap_1()
                                .bind_scale(&blocked_scale)
                                .bind_opacity(&blocked_op)
                                .child(
                                    text(move || traffic.get().blocked_queries.to_string())
                                        .text_size(px(Type::METRIC))
                                        .line_height(px(Leading::METRIC))
                                        .letter_spacing(px(Tracking::METRIC))
                                        .font_weight(FontWeight::BOLD)
                                        .tabular_nums()
                                        .text_color(Palette::TEXT_PRIMARY),
                                )
                                .child(
                                    text(move || language.get().resolve().metric_reqs_unit())
                                        .text_size(px(Type::CAPTION))
                                        .line_height(px(Leading::CAPTION))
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
                            .text_size(px(Type::CAPTION))
                            .line_height(px(Leading::CAPTION))
                            .tabular_nums()
                            .text_color(Palette::TEXT_MUTED),
                        ),
                )
                .child(
                    view()
                        .bg(Palette::BORDER)
                        .style_when(
                            move || is_ultra_narrow() && is_large_text(),
                            |s| s.h(px(1.0)).w_full(),
                        )
                        .style_when(
                            move || !(is_ultra_narrow() && is_large_text()),
                            |s| s.w(px(1.0)),
                        ),
                )
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .justify_center()
                        .gap_1()
                        .child(
                            text(move || language.get().resolve().metric_data_saved())
                                .text_size(px(Type::LABEL))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(Palette::TEXT_SECONDARY),
                        )
                        .child(
                            view()
                                .bind_scale(&saved_scale)
                                .bind_opacity(&saved_op)
                                .child(
                                    text(move || format_bytes(traffic.get().estimated_bytes_saved))
                                        .text_size(px(Type::METRIC))
                                        .line_height(px(Leading::METRIC))
                                        .letter_spacing(px(Tracking::METRIC))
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
                            .text_size(px(Type::CAPTION))
                            .line_height(px(Leading::CAPTION))
                            .text_pretty()
                            .text_color(Palette::TEXT_MUTED),
                        ),
                ),
        )
        .child(wave_canvas)
}

/// Truthful live overview of encrypted DNS, user-configured HTTPS/local filter sources,
/// and custom rules — with 1-tap navigation to each section and a CTA when 0 rules are active.
fn protection_overview_card(ctrl: AppController) -> View {
    let accent = ctrl.accent;
    let language = ctrl.language;
    let enabled = ctrl.protection_enabled;
    let onboarding_dismissed = ctrl.onboarding_dismissed;
    let cname_enabled = ctrl.cname_uncloaking;
    let subs = ctrl.subscriptions;
    let user_rules = ctrl.user_rules;
    let engine_stats = ctrl.engine_stats;
    let platform_os = ctrl.platform.os;
    let is_desktop = ctrl.platform.is_desktop;
    let sys_proxy_addr = ctrl.system_proxy_addr;
    let sys_proxy_active = ctrl.system_proxy_active;
    let chained_upstream = ctrl.chained_upstream_proxy;
    let jump_ctrl = ctrl.clone();
    let cta_ctrl = ctrl.clone();
    let p1_ctrl = ctrl.clone();
    let p2_ctrl = ctrl.clone();
    let p3_ctrl = ctrl;

    let dns_engine_active = move || enabled.get() && cname_enabled.get();
    let url_sources_active = move || {
        enabled.get()
            && subs
                .get()
                .iter()
                .any(|r| r.enabled && (r.rule_count > 0 || r.synced_live))
    };
    let custom_rules_active = move || enabled.get() && !user_rules.get().is_empty();

    card()
        .gap_3()
        .justify_between()
        .child(
            view()
                .gap_2()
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
                    text(move || {
                        let lang = language.get().resolve();
                        if is_desktop {
                            if !enabled.get() {
                                lang.desktop_proxy_paused_note().to_owned()
                            } else if let Some(addr) = sys_proxy_addr.get() {
                                if sys_proxy_active.get() || chained_upstream.get().is_some() {
                                    lang.fmt_desktop_proxy_route(
                                        &addr,
                                        chained_upstream.get().as_deref(),
                                    )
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
                    .max_w(px(PROSE_MAX_WIDTH))
                    .text_size(px(Type::LABEL))
                    .line_height(px(Leading::LABEL))
                    .text_pretty()
                    .text_color(Palette::TEXT_SECONDARY),
                )
                .child(when(
                    move || {
                        let s = engine_stats.get();
                        onboarding_dismissed.get()
                            && s.total_dns_rules() == 0
                            && s.http_path_rules == 0
                            && s.cosmetic_rules == 0
                    },
                    move || {
                        let starter_add = cta_ctrl.clone();
                        let jump_add = cta_ctrl.clone();
                        view()
                            .test_id("no-rules-cta-banner")
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .flex_wrap()
                            .gap_2()
                            .px_3()
                            .py_2()
                            .rounded(px(Radius::INPUT))
                            .border_curve(BorderCurve::Continuous)
                            .bg(move || accent.get().tokens().soft)
                            .child(
                                view()
                                    .flex_1()
                                    .min_w(px(170.0))
                                    .gap_1()
                                    .child(
                                        text(move || {
                                            language.get().resolve().protection_no_rules_title()
                                        })
                                        .text_size(px(Type::LABEL))
                                        .line_height(px(Leading::LABEL))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(move || accent.get().tokens().primary),
                                    )
                                    .child(
                                        text(move || {
                                            language.get().resolve().protection_no_rules_desc()
                                        })
                                        .text_size(px(Type::CAPTION))
                                        .line_height(px(Leading::CAPTION))
                                        .text_pretty()
                                        .text_color(Palette::TEXT_SECONDARY),
                                    ),
                            )
                            .child(
                                view()
                                    .flex_row()
                                    .flex_wrap()
                                    .items_center()
                                    .gap_2()
                                    .child(action_button(
                                        move || {
                                            SharedString::from(
                                                language.get().resolve().btn_use_starter_pack(),
                                            )
                                        },
                                        "Banner Use Starter Pack",
                                        true,
                                        accent,
                                        move || starter_add.subscribe_recommended_starter_pack(),
                                    ))
                                    .child(action_button(
                                        move || {
                                            SharedString::from(
                                                language.get().resolve().btn_add_rule_source(),
                                            )
                                        },
                                        "Add Rule Source URL",
                                        false,
                                        accent,
                                        move || {
                                            jump_add.filter_subtab.set(FilterSubTab::Subscriptions);
                                            jump_add.active_tab.set(AppTab::Filters);
                                        },
                                    )),
                            )
                    },
                )),
        )
        .child(
            view()
                .child(shield_pillar_row(
                    move || {
                        SharedString::from(language.get().resolve().shield_pillar_encrypted_dns())
                    },
                    move || {
                        SharedString::from(
                            language.get().resolve().status_pill(dns_engine_active()),
                        )
                    },
                    dns_engine_active,
                    "Open Encrypted DNS Settings",
                    accent,
                    move || {
                        p1_ctrl.show_advanced_settings.set(true);
                        p1_ctrl.active_tab.set(AppTab::Settings);
                    },
                ))
                .child(divider())
                .child(shield_pillar_row(
                    move || {
                        SharedString::from(language.get().resolve().shield_pillar_url_sources())
                    },
                    move || {
                        let list = subs.get();
                        let synced = list
                            .iter()
                            .filter(|r| r.enabled && r.rule_count > 0)
                            .count();
                        SharedString::from(
                            language
                                .get()
                                .resolve()
                                .fmt_pillar_sources_badge(synced, list.len()),
                        )
                    },
                    url_sources_active,
                    "Open Filter Sources",
                    accent,
                    move || {
                        p2_ctrl.filter_subtab.set(FilterSubTab::Subscriptions);
                        p2_ctrl.active_tab.set(AppTab::Filters);
                    },
                ))
                .child(divider())
                .child(shield_pillar_row(
                    move || {
                        SharedString::from(language.get().resolve().shield_pillar_custom_rules())
                    },
                    move || {
                        let count = user_rules.get().len();
                        SharedString::from(
                            language
                                .get()
                                .resolve()
                                .fmt_pillar_custom_rules_badge(count),
                        )
                    },
                    custom_rules_active,
                    "Open Custom Allow and Block Rules",
                    accent,
                    move || {
                        p3_ctrl.filter_subtab.set(FilterSubTab::CustomRules);
                        p3_ctrl.active_tab.set(AppTab::Filters);
                    },
                )),
        )
}

fn shield_pillar_row(
    label: impl IntoReactive<SharedString>,
    status_text: impl IntoReactive<SharedString>,
    active: impl Fn() -> bool + Copy + 'static,
    accessibility_label: &'static str,
    accent: Signal<crate::state::ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    button()
        .accessibility_label(Some(accessibility_label.into()))
        .on_press(on_press)
        .cursor_pointer()
        .w_full()
        .min_h(px(44.0))
        .flex_row()
        .items_center()
        .justify_between()
        .gap_2()
        .px_2()
        .py_2()
        .rounded(px(Radius::ROW))
        .border_curve(BorderCurve::Continuous)
        .bg(AdaptiveColor::TRANSPARENT)
        .transition_colors()
        .duration(DURATION_STATE_MS)
        .hover(|s| s.bg(Palette::CARD_HOVER))
        .active(|s| s.opacity(0.82))
        .focus_visible(move |s| {
            s.ring(px(2.0))
                .ring_color(move || accent.get().tokens().primary)
        })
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
                            if active() {
                                Palette::RUNNING_DOT
                            } else {
                                Palette::SHIELD_PAUSED
                            }
                        }),
                )
                .child(
                    view().flex_1().min_w(px(0.0)).child(
                        text(label)
                            .truncate()
                            .text_size(px(Type::LABEL))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(Palette::TEXT_PRIMARY),
                    ),
                ),
        )
        .child(
            text(status_text)
                .text_size(px(Type::CAPTION))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || {
                    if active() {
                        Palette::ALLOWED
                    } else {
                        Palette::TEXT_MUTED
                    }
                }),
        )
}

/// Non-blocking, skippable 3-step first-run activation checklist on Protection home.
fn getting_started_section(ctrl: AppController) -> impl IntoElement {
    let dismissed = ctrl.onboarding_dismissed;
    when(
        move || !dismissed.get(),
        move || getting_started_card(ctrl.clone()),
    )
}

fn getting_started_card(ctrl: AppController) -> impl IntoElement {
    let accent = ctrl.accent;
    let language = ctrl.language;
    let enabled = ctrl.protection_enabled;
    let consent = ctrl.privacy_consent_accepted;
    let engine = ctrl.engine_stats;
    let traffic = ctrl.traffic_stats;
    let refreshing = ctrl.refreshing_lists;
    let sub_err = ctrl.subscriptions_error;
    let last_inspection = ctrl.last_inspection;

    let dismiss_ctrl = ctrl.clone();
    let toggle_ctrl = ctrl.clone();
    let starter_ctrl = ctrl.clone();
    let retry_ctrl = ctrl.clone();
    let custom_url_ctrl = ctrl.clone();
    let test_ctrl = ctrl.clone();
    let more_tests_ctrl = ctrl;

    let step1_done = move || enabled.get() && consent.get();
    let step2_done = move || {
        let s = engine.get();
        s.total_dns_rules() > 0 || s.http_path_rules > 0 || s.cosmetic_rules > 0
    };
    let step3_done = move || {
        last_inspection
            .get()
            .is_some_and(|r| r.outcome.is_blocked())
            || traffic.get().blocked_queries > 0
    };
    let done_count =
        move || usize::from(step1_done()) + usize::from(step2_done()) + usize::from(step3_done());
    let all_done = move || done_count() == 3;

    card()
        .test_id("getting-started-card")
        .gap_3()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(card_header(ICON_SHIELD, move || {
                    SharedString::from(language.get().resolve().onboarding_title())
                }))
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(badge(
                            move || {
                                SharedString::from(
                                    language
                                        .get()
                                        .resolve()
                                        .onboarding_progress_badge(done_count(), 3),
                                )
                            },
                            move || {
                                if all_done() {
                                    Palette::ALLOWED
                                } else {
                                    accent.get().tokens().primary
                                }
                            },
                            move || {
                                if all_done() {
                                    Palette::ALLOWED_SOFT
                                } else {
                                    accent.get().tokens().soft
                                }
                            },
                        ))
                        .child(action_button(
                            move || {
                                let lang = language.get().resolve();
                                SharedString::from(if all_done() {
                                    lang.btn_done()
                                } else {
                                    lang.btn_skip()
                                })
                            },
                            "Dismiss Quick Setup",
                            false,
                            accent,
                            move || dismiss_ctrl.dismiss_onboarding(),
                        )),
                ),
        )
        .child(
            text(move || language.get().resolve().onboarding_subtitle())
                .max_w(px(PROSE_MAX_WIDTH))
                .text_size(px(Type::LABEL))
                .line_height(px(Leading::LABEL))
                .text_pretty()
                .text_color(Palette::TEXT_SECONDARY),
        )
        .child(
            view()
                .gap_2()
                .child(onboarding_step_tile(
                    "onboarding-step-1",
                    move || SharedString::from(language.get().resolve().onboarding_step1_title()),
                    move || SharedString::from(language.get().resolve().onboarding_step1_desc()),
                    move || {
                        let lang = language.get().resolve();
                        SharedString::from(if step1_done() {
                            lang.status_pill(true)
                        } else {
                            lang.onboarding_badge_next()
                        })
                    },
                    step1_done,
                    move || !step1_done(),
                    accent,
                    view().child(when(
                        move || !step1_done(),
                        move || {
                            let tc = toggle_ctrl.clone();
                            action_button(
                                move || {
                                    SharedString::from(
                                        language.get().resolve().hero_toggle_action(false),
                                    )
                                },
                                "Enable Protection Step",
                                true,
                                accent,
                                move || tc.toggle_protection(),
                            )
                        },
                    )),
                    view(),
                ))
                .child(onboarding_step_tile(
                    "onboarding-step-2",
                    move || SharedString::from(language.get().resolve().onboarding_step2_title()),
                    move || SharedString::from(language.get().resolve().onboarding_step2_desc()),
                    move || {
                        let lang = language.get().resolve();
                        SharedString::from(if step2_done() {
                            let s = engine.get();
                            let total = s.total_dns_rules() + s.http_path_rules + s.cosmetic_rules;
                            lang.fmt_onboarding_rules_loaded(&format_count(total))
                        } else if refreshing.get() {
                            lang.onboarding_badge_syncing().to_owned()
                        } else if step1_done() {
                            lang.onboarding_badge_next().to_owned()
                        } else {
                            lang.onboarding_badge_waiting().to_owned()
                        })
                    },
                    step2_done,
                    move || step1_done() && !step2_done(),
                    accent,
                    view()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(when(
                            move || !step2_done(),
                            move || {
                                let sc = starter_ctrl.clone();
                                let rc = retry_ctrl.clone();
                                let uc = custom_url_ctrl.clone();
                                view()
                                    .flex_row()
                                    .flex_wrap()
                                    .items_center()
                                    .gap_2()
                                    .child(action_button_busy(
                                        ICON_REFRESH,
                                        move || {
                                            let lang = language.get().resolve();
                                            SharedString::from(if refreshing.get() {
                                                lang.onboarding_badge_syncing()
                                            } else if sub_err.get().is_some() {
                                                lang.btn_retry()
                                            } else {
                                                lang.btn_use_starter_pack()
                                            })
                                        },
                                        "Load Starter Filter Pack",
                                        true,
                                        move || refreshing.get(),
                                        accent,
                                        move || {
                                            if refreshing.get_untracked() {
                                                return;
                                            }
                                            if sub_err.get_untracked().is_some()
                                                && !rc.subscriptions.get_untracked().is_empty()
                                            {
                                                rc.refresh_subscriptions();
                                            } else {
                                                sc.subscribe_recommended_starter_pack();
                                            }
                                        },
                                    ))
                                    .child(action_button(
                                        move || {
                                            SharedString::from(
                                                language.get().resolve().btn_custom_url(),
                                            )
                                        },
                                        "Add Custom Filter URL",
                                        false,
                                        accent,
                                        move || {
                                            uc.filter_subtab.set(FilterSubTab::Subscriptions);
                                            uc.active_tab.set(AppTab::Filters);
                                        },
                                    ))
                            },
                        )),
                    view().child(when(
                        move || !step2_done() && sub_err.get().is_some(),
                        move || {
                            text(move || sub_err.get().unwrap_or_default())
                                .text_size(px(Type::CAPTION))
                                .line_height(px(Leading::CAPTION))
                                .text_pretty()
                                .text_color(Palette::BLOCKED)
                        },
                    )),
                ))
                .child(onboarding_step_tile(
                    "onboarding-step-3",
                    move || SharedString::from(language.get().resolve().onboarding_step3_title()),
                    move || SharedString::from(language.get().resolve().onboarding_step3_desc()),
                    move || {
                        let lang = language.get().resolve();
                        SharedString::from(if step3_done() {
                            lang.onboarding_badge_verified()
                        } else if step1_done() && step2_done() {
                            lang.onboarding_badge_next()
                        } else {
                            lang.onboarding_badge_waiting()
                        })
                    },
                    step3_done,
                    move || step1_done() && step2_done() && !step3_done(),
                    accent,
                    view()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(when(
                            move || !step3_done(),
                            move || {
                                let tc = test_ctrl.clone();
                                action_button(
                                    move || {
                                        SharedString::from(
                                            language.get().resolve().btn_test_tracker(),
                                        )
                                    },
                                    "Test Sample Tracker Domain",
                                    true,
                                    accent,
                                    move || tc.run_onboarding_sample_test(),
                                )
                            },
                        ))
                        .child(when(step3_done, move || {
                            let mc = more_tests_ctrl.clone();
                            action_button(
                                move || {
                                    SharedString::from(
                                        language.get().resolve().btn_open_inspector(),
                                    )
                                },
                                "Open Rule Inspector",
                                false,
                                accent,
                                move || {
                                    mc.open_rule_inspector();
                                },
                            )
                        })),
                    view().child(when(
                        move || last_inspection.get().is_some(),
                        move || {
                            let is_blocked_fn = move || {
                                last_inspection
                                    .get()
                                    .is_some_and(|r| r.outcome.is_blocked())
                            };
                            view()
                                .gap_1()
                                .child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .justify_between()
                                        .gap_2()
                                        .px_3()
                                        .py_2()
                                        .rounded(px(Radius::ROW))
                                        .border_curve(BorderCurve::Continuous)
                                        .bg(move || {
                                            if is_blocked_fn() {
                                                Palette::BLOCKED_SOFT
                                            } else {
                                                Palette::ALLOWED_SOFT
                                            }
                                        })
                                        .transition_colors()
                                        .duration(DURATION_STATE_MS)
                                        .child(
                                            view()
                                                .flex_1()
                                                .min_w(px(0.0))
                                                .gap_1()
                                                .child(
                                                    text(move || {
                                                        last_inspection
                                                            .get()
                                                            .map_or_else(String::new, |r| r.domain)
                                                    })
                                                    .truncate()
                                                    .text_size(px(Type::LABEL))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(Palette::TEXT_PRIMARY),
                                                )
                                                .child(
                                                    text(move || {
                                                        let lang = language.get().resolve();
                                                        let active = enabled.get();
                                                        last_inspection.get().map_or_else(
                                                            String::new,
                                                            |r| {
                                                                lang.fmt_inspection_detail(
                                                                    active,
                                                                    r.matched_rule.as_deref(),
                                                                    r.list_id.as_deref(),
                                                                    r.latency_us,
                                                                )
                                                            },
                                                        )
                                                    })
                                                    .text_size(px(Type::CAPTION))
                                                    .line_height(px(Leading::CAPTION))
                                                    .tabular_nums()
                                                    .text_color(Palette::TEXT_SECONDARY),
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
                                                if is_blocked_fn() {
                                                    Palette::BLOCKED
                                                } else {
                                                    Palette::ALLOWED
                                                }
                                            },
                                            Palette::CARD,
                                        )),
                                )
                                .child(when(
                                    move || !is_blocked_fn() && (!step1_done() || !step2_done()),
                                    move || {
                                        text(move || {
                                            language.get().resolve().onboarding_step3_hint_prereq()
                                        })
                                        .text_size(px(Type::CAPTION))
                                        .line_height(px(Leading::CAPTION))
                                        .text_pretty()
                                        .text_color(Palette::TEXT_MUTED)
                                    },
                                ))
                        },
                    )),
                )),
        )
}

#[allow(clippy::too_many_arguments)]
fn onboarding_step_tile(
    test_id: &'static str,
    title: impl IntoReactive<SharedString>,
    subtitle: impl IntoReactive<SharedString>,
    status_label: impl IntoReactive<SharedString>,
    is_done: impl Fn() -> bool + Copy + 'static,
    is_active: impl Fn() -> bool + Copy + 'static,
    accent: Signal<crate::state::ThemeAccent>,
    actions: View,
    detail: View,
) -> View {
    tone_tile()
        .test_id(test_id)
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
                                .w(px(18.0))
                                .h(px(18.0))
                                .rounded_full()
                                .flex_shrink_0()
                                .items_center()
                                .justify_center()
                                .bg(move || {
                                    if is_done() {
                                        Palette::ALLOWED_SOFT
                                    } else if is_active() {
                                        accent.get().tokens().soft
                                    } else {
                                        Palette::BORDER
                                    }
                                })
                                .child(when(is_done, move || {
                                    glyph(ICON_CHECK, 11.0, Palette::ALLOWED)
                                }))
                                .child(when(
                                    move || !is_done(),
                                    move || {
                                        view().w(px(7.0)).h(px(7.0)).rounded_full().bg(move || {
                                            if is_active() {
                                                accent.get().tokens().primary
                                            } else {
                                                Palette::SHIELD_PAUSED
                                            }
                                        })
                                    },
                                )),
                        )
                        .child(
                            view().flex_1().min_w(px(0.0)).child(
                                text(title)
                                    .truncate()
                                    .text_size(px(Type::BODY))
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
                        } else if is_active() {
                            accent.get().tokens().primary
                        } else {
                            Palette::TEXT_MUTED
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
                .flex_wrap()
                .gap_2()
                .child(
                    view().flex_1().min_w(px(160.0)).child(
                        text(subtitle)
                            .text_size(px(Type::CAPTION))
                            .line_height(px(Leading::CAPTION))
                            .text_pretty()
                            .text_color(Palette::TEXT_MUTED),
                    ),
                )
                .child(actions),
        )
        .child(detail)
}

/// Mobile Silent Background & Optional Status Notification Guided Setup card.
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
    let silent_bg = ctrl.background_silent_mode;
    let battery_ok = ctrl.battery_unrestricted;
    let battery_confirmed = ctrl.battery_unrestricted_confirmed;
    let private_dns = ctrl.private_dns_host;

    let hide_ctrl = ctrl.clone();
    let ready_ctrl = ctrl.clone();
    let badge_ctrl = ctrl.clone();
    let done_ctrl = ctrl.clone();
    let warn_ctrl = ctrl.clone();
    let cta_ctrl = ctrl.clone();
    let notif_ctrl = ctrl.clone();
    let battery_ctrl = ctrl.clone();
    let net_ctrl = ctrl.clone();
    let ios_export_ctrl = ctrl.clone();
    let settings_ctrl = ctrl.clone();

    let battery_ready = move || battery_ok.get() == Some(true) || battery_confirmed.get();

    let is_ready = std::rc::Rc::new(move || {
        let notif_ready =
            ready_ctrl.lockscreen_notif_guide_status() == MobileNotifStatusKind::Ready;
        if is_android {
            notif_ready && battery_ready() && private_dns.get().is_none()
        } else {
            notif_ready && silent_bg.get()
        }
    });
    let ready_label = is_ready.clone();
    let ready_fg = is_ready.clone();
    let ready_bg = is_ready;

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
                                SharedString::from(if ready_label() {
                                    lang.mobile_bg_badge_ready()
                                } else {
                                    lang.mobile_bg_badge_setup()
                                })
                            },
                            move || {
                                if ready_fg() {
                                    Palette::ALLOWED
                                } else {
                                    accent.get().tokens().primary
                                }
                            },
                            move || {
                                if ready_bg() {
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
                .max_w(px(PROSE_MAX_WIDTH))
                .text_size(px(Type::LABEL))
                .line_height(px(Leading::LABEL))
                .text_pretty()
                .text_color(Palette::TEXT_SECONDARY),
        )
        // Android Strict Private DNS warning (bypasses local VPN DNS interception when enabled)
        .child(when(
            move || is_android && private_dns.get().is_some(),
            move || {
                let dns_ctrl = net_ctrl.clone();
                mobile_guide_step_row(
                    move || {
                        SharedString::from(language.get().resolve().android_private_dns_title())
                    },
                    move || {
                        let host = private_dns.get().unwrap_or_default();
                        SharedString::from(
                            language.get().resolve().fmt_android_private_dns_desc(&host),
                        )
                    },
                    move || SharedString::from(language.get().resolve().mobile_bg_badge_pending()),
                    || false,
                    || true,
                    move || {
                        SharedString::from(language.get().resolve().btn_open_network_settings())
                    },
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
                SharedString::from(match badge_ctrl.lockscreen_notif_guide_status() {
                    MobileNotifStatusKind::Ready => lang.mobile_bg_badge_granted(),
                    MobileNotifStatusKind::Denied => lang.mobile_bg_badge_denied(),
                    MobileNotifStatusKind::Pending => lang.mobile_bg_badge_pending(),
                })
            },
            move || done_ctrl.lockscreen_notif_guide_status() == MobileNotifStatusKind::Ready,
            move || warn_ctrl.lockscreen_notif_guide_status() == MobileNotifStatusKind::Denied,
            move || {
                let lang = language.get().resolve();
                SharedString::from(match cta_ctrl.lockscreen_notif_guide_status() {
                    MobileNotifStatusKind::Ready => lang.btn_sync_status_now(),
                    MobileNotifStatusKind::Denied => lang.btn_go_configure(),
                    MobileNotifStatusKind::Pending => lang.btn_authorize_now(),
                })
            },
            "Enable Lock-Screen Status",
            accent,
            move || notif_ctrl.trigger_lockscreen_status_action(),
        ))
        .child(when(
            move || is_android,
            move || android_battery_settings_row(battery_ctrl.clone()),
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

pub(super) fn android_battery_settings_row(ctrl: AppController) -> View {
    let language = ctrl.language;
    let accent = ctrl.accent;
    let battery_ok = ctrl.battery_unrestricted;
    let battery_confirmed = ctrl.battery_unrestricted_confirmed;
    let battery_visited = ctrl.battery_setup_visited;
    let battery_ready = move || battery_ok.get() == Some(true) || battery_confirmed.get();
    let confirm_ctrl = ctrl.clone();

    mobile_guide_step_row(
        move || SharedString::from(language.get().resolve().mobile_step_battery_title()),
        move || SharedString::from(language.get().resolve().mobile_step_battery_desc()),
        move || {
            let lang = language.get().resolve();
            SharedString::from(if battery_ok.get() == Some(true) {
                lang.mobile_bg_badge_granted()
            } else if battery_confirmed.get() {
                lang.mobile_bg_badge_confirmed()
            } else {
                lang.mobile_bg_badge_setup()
            })
        },
        battery_ready,
        || false,
        move || SharedString::from(language.get().resolve().btn_battery_whitelist()),
        "Open App Battery Settings",
        accent,
        move || ctrl.request_android_battery_whitelist(),
    )
    .child(when(
        move || !battery_ready() && battery_visited.get(),
        move || {
            let confirm_ctrl = confirm_ctrl.clone();
            view()
                .test_id("android-battery-oem-confirm-row")
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .pt_1()
                .child(
                    view().flex_1().min_w(px(140.0)).child(
                        text(move || language.get().resolve().mobile_battery_oem_confirm_prompt())
                            .text_size(px(Type::CAPTION))
                            .line_height(px(Leading::CAPTION))
                            .text_pretty()
                            .text_color(Palette::TEXT_SECONDARY),
                    ),
                )
                .child(action_button(
                    move || {
                        SharedString::from(
                            language.get().resolve().btn_confirm_battery_unrestricted(),
                        )
                    },
                    "Confirm Battery Unrestricted",
                    true,
                    accent,
                    move || confirm_ctrl.confirm_android_battery_unrestricted(),
                ))
        },
    ))
}

#[allow(clippy::too_many_arguments)]
fn mobile_guide_step_row(
    title: impl IntoReactive<SharedString>,
    subtitle: impl IntoReactive<SharedString>,
    status_label: impl IntoReactive<SharedString>,
    is_done: impl Fn() -> bool + 'static,
    is_warn: impl Fn() -> bool + 'static,
    cta_label: impl IntoReactive<SharedString>,
    cta_a11y: &'static str,
    accent: Signal<crate::state::ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> View {
    let is_done = std::rc::Rc::new(is_done);
    let is_warn = std::rc::Rc::new(is_warn);
    let dot_done = is_done.clone();
    let dot_warn = is_warn.clone();
    let badge_done = is_done;
    let badge_warn = is_warn;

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
                                    if dot_done() {
                                        Palette::RUNNING_DOT
                                    } else if dot_warn() {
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
                                    .text_size(px(Type::BODY))
                                    .line_height(px(Leading::BODY))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(Palette::TEXT_PRIMARY),
                            ),
                        ),
                )
                .child(badge(
                    status_label,
                    move || {
                        if badge_done() {
                            Palette::ALLOWED
                        } else if badge_warn() {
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
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    view().flex_1().min_w(px(160.0)).child(
                        text(subtitle)
                            .text_size(px(Type::CAPTION))
                            .line_height(px(Leading::CAPTION))
                            .text_pretty()
                            .text_color(Palette::TEXT_MUTED),
                    ),
                )
                .child(action_button(cta_label, cta_a11y, false, accent, on_press)),
        )
}

/// Progressive-disclosure wrapper hiding domain rule diagnostics until requested.
fn diagnostics_disclosure(ctrl: AppController) -> impl IntoElement {
    let show = ctrl.show_diagnostics;
    let language = ctrl.language;
    let accent = ctrl.accent;
    let body_ctrl = ctrl.clone();
    let section_ref = element_ref();
    let reveal_seq = ctrl.diagnostics_reveal_seq;
    let reveal_effect_ctrl = ctrl.clone();
    let reveal_layout_ctrl = ctrl;
    let reveal_if_pending = move |c: &AppController| {
        if section_ref.node().is_some() && c.take_pending_diagnostics_reveal() {
            section_ref.reveal(
                RevealOptions::default()
                    .vertical(ScrollAlignment::Start)
                    .animated(!reduce_motion()),
            );
        }
    };

    effect(move || {
        let _ = reveal_seq.get();
        reveal_if_pending(&reveal_effect_ctrl);
    });

    view()
        .test_id("diagnostics-disclosure")
        .element_ref(&section_ref)
        .on_layout(move |_: &Bounds<Points>| {
            reveal_if_pending(&reveal_layout_ctrl);
        })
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

/// Compact recessed domain lookup card with RFC-2606 example chips and instant verdict.
fn domain_inspector_card(ctrl: AppController) -> impl IntoElement {
    let submit_ctrl = ctrl.clone();
    let check_ctrl = ctrl.clone();
    let chip1 = ctrl.clone();
    let chip2 = ctrl.clone();
    let chip3 = ctrl.clone();
    let chip4 = ctrl.clone();
    let enabled = ctrl.protection_enabled;
    let last_inspection = ctrl.last_inspection;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let input_ref = element_ref();
    let reveal_seq = ctrl.diagnostics_reveal_seq;
    let focus_effect_ctrl = ctrl.clone();
    let focus_layout_ctrl = ctrl.clone();
    let focus_if_pending = move |c: &AppController| {
        if input_ref.node().is_some() && c.take_pending_diagnostics_focus() {
            input_ref.focus();
        }
    };

    effect(move || {
        let _ = reveal_seq.get();
        focus_if_pending(&focus_effect_ctrl);
    });

    card()
        .gap_3()
        .child(
            view()
                .gap_1()
                .child(input_action_row(
                    text_input(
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
                    )
                    .element_ref(&input_ref)
                    .on_layout(move |_: &Bounds<Points>| {
                        focus_if_pending(&focus_layout_ctrl);
                    }),
                    action_button(
                        move || SharedString::from(language.get().resolve().btn_check()),
                        "Check Domain",
                        true,
                        accent,
                        move || check_ctrl.inspect_current_input(),
                    ),
                ))
                .child(inline_field_error(ctrl.domain_input_error)),
        )
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(chip_button(
                    "tracker-test.example.invalid",
                    "Quick test tracker-test.example.invalid",
                    move || {
                        chip1.inspect_domain_text("tracker-test.example.invalid");
                    },
                ))
                .child(chip_button(
                    "cname-tracker.example.invalid",
                    "Quick test cname-tracker.example.invalid",
                    move || {
                        chip2.inspect_domain_text("cname-tracker.example.invalid");
                    },
                ))
                .child(chip_button(
                    "threat-test.example.invalid",
                    "Quick test threat-test.example.invalid",
                    move || {
                        chip3.inspect_domain_text("threat-test.example.invalid");
                    },
                ))
                .child(chip_button(
                    "example.com",
                    "Quick test example.com",
                    move || {
                        chip4.inspect_domain_text("example.com");
                    },
                )),
        )
        .child({
            let override_ctrl = ctrl;
            when(
                move || last_inspection.get().is_some(),
                move || {
                    let action_ctrl = override_ctrl.clone();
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
                                        .flex_wrap()
                                        .gap_2()
                                        .child(
                                            view()
                                                .flex_1()
                                                .min_w(px(140.0))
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
                                                        .items_center()
                                                        .justify_center()
                                                        .flex_shrink_0()
                                                        .child(glyph_reactive(
                                                            move || {
                                                                if last_inspection
                                                                    .get()
                                                                    .is_some_and(|r| {
                                                                        r.outcome.is_blocked()
                                                                    })
                                                                {
                                                                    ICON_SHIELD
                                                                } else {
                                                                    ICON_CHECK
                                                                }
                                                            },
                                                            14.0,
                                                            move || {
                                                                if last_inspection
                                                                    .get()
                                                                    .is_some_and(|r| {
                                                                        r.outcome.is_blocked()
                                                                    })
                                                                {
                                                                    Palette::BLOCKED
                                                                } else {
                                                                    Palette::ALLOWED
                                                                }
                                                            },
                                                        )),
                                                )
                                                .child(
                                                    view().flex_1().min_w(px(0.0)).child(
                                                        text(move || {
                                                            last_inspection
                                                                .get()
                                                                .map_or_else(String::new, |r| {
                                                                    r.domain
                                                                })
                                                        })
                                                        .truncate()
                                                        .text_size(px(Type::SUBHEAD))
                                                        .line_height(px(Leading::SUBHEAD))
                                                        .font_weight(FontWeight::BOLD)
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
                                                .child(badge(
                                                    move || {
                                                        let lang = language.get().resolve();
                                                        SharedString::from(
                                                            last_inspection
                                                                .get()
                                                                .map_or("—", |r| {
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
                                                ))
                                                .child(when(
                                                    move || {
                                                        last_inspection.get().is_some_and(|r| {
                                                            can_quick_override_domain(&r.domain)
                                                        })
                                                    },
                                                    move || {
                                                        let act = action_ctrl.clone();
                                                        action_button(
                                                            move || {
                                                                let lang = language.get().resolve();
                                                                let blocked = last_inspection
                                                                    .get()
                                                                    .is_some_and(|r| {
                                                                        r.outcome.is_blocked()
                                                                    });
                                                                SharedString::from(if blocked {
                                                                    lang.btn_allow()
                                                                } else {
                                                                    lang.btn_block()
                                                                })
                                                            },
                                                            "Override Inspected Domain Rule",
                                                            false,
                                                            accent,
                                                            move || {
                                                                if let Some(insp) =
                                                                    last_inspection.get_untracked()
                                                                {
                                                                    if insp.outcome.is_blocked() {
                                                                        act.quick_allow_domain(
                                                                            &insp.domain,
                                                                        );
                                                                    } else {
                                                                        act.quick_block_domain(
                                                                            &insp.domain,
                                                                        );
                                                                    }
                                                                }
                                                            },
                                                        )
                                                    },
                                                )),
                                        ),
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
                                    .text_size(px(Type::CAPTION))
                                    .line_height(px(Leading::CAPTION))
                                    .tabular_nums()
                                    .text_pretty()
                                    .text_color(Palette::TEXT_SECONDARY),
                                ),
                        )
                },
            )
        })
}
