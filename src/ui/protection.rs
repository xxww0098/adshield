//! Protection (Home) tab:
//! 1. Hero `Status` card with 10-lobe scalloped one-tap On/Off toggle
//! 2. `Shield activity` 2-column wave sparkline telemetry deck (Blocked + Data Saved)
//! 3. `Auto protection` plain-language summary of active privacy shields + quick link to Rules
//! 4. Collapsible `Rule test & diagnostics` disclosure drawer (collapsed by default)

use std::f32::consts::TAU;

use nsh_base::button;
use nsh_core::{
    TouchEvent, TouchPhase, TransformKind,
    canvas::{CanvasGradient, CanvasOp, FillRule, LineCap, LineJoin, Num, PathOp, svg_path},
    element::CanvasArg,
    prelude::*,
};

use crate::{
    state::{
        AppController, AppTab, CompatibilityMode, CompatibilityStatus, FilterSubTab,
        MobileNotifStatusKind, QueryLogEntry, SubscriptionRow, TELEMETRY_WAVE_BUCKETS,
        can_quick_override_domain, upstream_preset_by_id,
    },
    ui::{
        icons::{
            ICON_BELL, ICON_CHECK, ICON_CHEVRON_RIGHT, ICON_GAUGE, ICON_GLOBE, ICON_LOCK,
            ICON_PULSE, ICON_REFRESH, ICON_SEARCH, ICON_SHIELD, ICON_SLIDERS, PAUSE_SOLID,
            PLAY_SOLID, SCALLOP_10_BG, SCALLOP_10_PATH, glyph, glyph_reactive, svg_inline,
        },
        motion::{
            DURATION_FEEDBACK_MS, DURATION_STATE_MS, HeroFieldMotion, HeroShieldMotion,
            TelemetryWaveMotion, animated_ratio, live_dot_halo, live_dot_opacity, pulse_on_change,
            reveal_on_mount,
        },
        theme::{
            ActionTone, FONT_MONO, Leading, PAGE_MAX_WIDTH, PROSE_MAX_WIDTH, Palette, Radius,
            SemanticTone, Space, Tracking, Type, action_button, adaptive_action_button,
            adaptive_icon_action_button_busy, badge, canvas_color, card, card_error_banner,
            card_header_accent, chip_button, disclosure_button, divider, format_bytes,
            format_bytes_parts, format_count, hero_shadows, inline_copy_chip, inline_field_error,
            input_action_row, is_bento_layout, is_large_text, is_ultra_narrow, is_wide_layout,
            page_scroll_body, semantic_pill_button, surface_action_button, text_input,
            tonal_action_button, tone_tile,
        },
    },
};

/// Maximum number of recent DNS query rows shown in the Protection dashboard preview card.
const RECENT_QUERIES_PREVIEW_LIMIT: usize = 3;

/// Splits wide desktop/tablet Bento content into two independent top-aligned columns
/// (`46% / 54%`) so the telemetry wave and recent-queries feed have breathing room while
/// each card sizes to its own content.
fn bento_split(left: View, right: View) -> View {
    view()
        .flex_row()
        .items_start()
        .gap(px(Space::SECTION))
        .child(left.flex_1().flex_grow(46.0).min_w(px(0.0)))
        .child(right.flex_1().flex_grow(54.0).min_w(px(0.0)))
}

/// Renders the streamlined Protection home tab (1-col < 900pt / 2-col asymmetric Bento >= 900pt).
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
                let dismissed = bento_ctrl.onboarding_dismissed;
                let split_ctrl = bento_ctrl.clone();
                let stacked_ctrl = bento_ctrl.clone();
                view()
                    .gap(px(Space::SECTION))
                    .child(when(
                        move || !dismissed.get(),
                        move || {
                            view()
                                .gap(px(Space::SECTION))
                                .child(bento_split(
                                    hero_status_card(split_ctrl.clone()),
                                    activity_wave_card(split_ctrl.clone()),
                                ))
                                .child(getting_started_section(split_ctrl.clone()))
                                .child(bento_split(
                                    protection_overview_card(split_ctrl.clone()),
                                    recent_queries_preview_card(split_ctrl.clone()),
                                ))
                        },
                    ))
                    .child(when(
                        move || dismissed.get(),
                        move || {
                            let left_col = view()
                                .gap(px(Space::SECTION))
                                .child(hero_status_card(stacked_ctrl.clone()))
                                .child(protection_overview_card(stacked_ctrl.clone()));
                            let right_col = view()
                                .gap(px(Space::SECTION))
                                .child(activity_wave_card(stacked_ctrl.clone()))
                                .child(recent_queries_preview_card(stacked_ctrl.clone()));
                            bento_split(left_col, right_col)
                        },
                    ))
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
        .test_id("recent-queries-preview-card")
        .gap_3()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(card_header_accent(
                    ICON_PULSE,
                    move || SharedString::from(language.get().resolve().recent_queries_title()),
                    accent,
                ))
                .child(tonal_action_button(
                    move || SharedString::from(language.get().resolve().btn_view_all()),
                    "Open Activity Log",
                    accent,
                    move || {
                        jump_ctrl.active_tab.set(AppTab::Activity);
                        jump_ctrl.refresh_telemetry();
                    },
                )),
        )
        .child(
            view()
                .child(when(
                    move || logs.get().is_empty(),
                    move || {
                        tone_tile()
                            .w_full()
                            .py_5()
                            .px_4()
                            .items_center()
                            .justify_center()
                            .gap_2()
                            .child(
                                view()
                                    .w(px(36.0))
                                    .h(px(36.0))
                                    .rounded(px(Radius::ROW))
                                    .border_curve(BorderCurve::Continuous)
                                    .bg(Palette::CARD)
                                    .border_1()
                                    .border_color(Palette::CARD_RING)
                                    .items_center()
                                    .justify_center()
                                    .child(glyph(ICON_PULSE, 17.0, Palette::TEXT_SECONDARY)),
                            )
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
                        view().gap(px(6.0)).child(each(
                            move || {
                                logs.get()
                                    .into_iter()
                                    .take(RECENT_QUERIES_PREVIEW_LIMIT)
                                    .collect::<Vec<_>>()
                            },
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
                        ))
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
    let pairing = ctrl.mobile_pairing;
    let selected = move || {
        pairing.with(|p| {
            p.as_ref()
                .is_some_and(|p| p.mode != CompatibilityMode::LocalVpn)
        })
    };
    view()
        .child(when(
            move || !selected(),
            move || vpn_status_card(normal.clone()),
        ))
        .child(when(selected, move || {
            compatibility_card(alternative.clone())
        }))
}

fn compatibility_card(ctrl: AppController) -> View {
    let language = ctrl.language;
    let accent = ctrl.accent;
    let pairing = ctrl.mobile_pairing;
    let status = ctrl.compatibility_status;
    let error = ctrl.compatibility_error;
    let engine = ctrl.engine_stats;
    let subscriptions = ctrl.subscriptions;
    let refreshing = ctrl.refreshing_lists;
    let paused = move || {
        pairing.with(|p| {
            p.as_ref()
                .is_some_and(|p| p.mode == CompatibilityMode::Paused)
        })
    };

    let port_ctrl = ctrl.clone();
    let toggle = ctrl.clone();
    let zero_ctrl = ctrl.clone();
    let retry = ctrl;

    let hero_split = view()
        .flex_1()
        .flex_row()
        .items_stretch()
        .child(
            view()
                .flex_1()
                .min_w(px(0.0))
                .py_4()
                .pr_3()
                .style_with(|s| s.pl(px(if is_wide_layout() { 20.0 } else { 16.0 })))
                .justify_between()
                .gap_3()
                .child(
                    view()
                        .gap_1()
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
                                                .w(px(8.0))
                                                .h(px(8.0))
                                                .rounded_full()
                                                .flex_shrink_0()
                                                .bg(move || {
                                                    if paused() {
                                                        Palette::SHIELD_PAUSED
                                                    } else if matches!(
                                                        status.get(),
                                                        CompatibilityStatus::Unavailable
                                                            | CompatibilityStatus::MissingLists
                                                    ) || error.get().is_some()
                                                    {
                                                        Palette::AMBER
                                                    } else if status.get()
                                                        == CompatibilityStatus::Fetched
                                                    {
                                                        Palette::RUNNING_DOT
                                                    } else {
                                                        accent.get().tokens().primary
                                                    }
                                                })
                                                .transition_colors()
                                                .duration(DURATION_STATE_MS),
                                        )
                                        .child(
                                            view().flex_1().min_w(px(0.0)).child(
                                                text(move || {
                                                    language.get().resolve().compat_title()
                                                })
                                                .truncate()
                                                .text_size(px(Type::SUBHEAD))
                                                .line_height(px(Leading::SUBHEAD))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(Palette::TEXT_PRIMARY),
                                            ),
                                        ),
                                )
                                .child(
                                    text("Mihomo")
                                        .flex_shrink_0()
                                        .text_size(px(Type::CAPTION))
                                        .line_height(px(Leading::CAPTION))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(Palette::TEXT_MUTED),
                                ),
                        )
                        .child(
                            view()
                                .flex_row()
                                .items_baseline()
                                .gap(px(6.0))
                                .child(
                                    text(move || format_count(engine.get().total_dns_rules()))
                                        .text_size(px(26.0))
                                        .line_height(px(30.0))
                                        .letter_spacing(px(-0.45))
                                        .font_weight(FontWeight::BOLD)
                                        .tabular_nums()
                                        .text_color(Palette::TEXT_PRIMARY),
                                )
                                .child(
                                    text(move || language.get().resolve().active_rules_label())
                                        .truncate()
                                        .text_size(px(Type::LABEL))
                                        .line_height(px(Leading::LABEL))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(Palette::TEXT_SECONDARY),
                                ),
                        )
                        .child(
                            text(move || {
                                language
                                    .get()
                                    .resolve()
                                    .compat_status(status.get(), paused())
                            })
                            .text_size(px(Type::CAPTION))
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
                .child(
                    view().gap_2().child(divider()).child(
                        view()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(hero_stat_column(
                                move || {
                                    SharedString::from(language.get().resolve().hero_stat_lists())
                                },
                                move || {
                                    subscriptions.with(|subs| {
                                        SharedString::from(format!(
                                            "{}/{}",
                                            SubscriptionRow::count_switched_on(subs),
                                            subs.len()
                                        ))
                                    })
                                },
                            ))
                            .child(
                                view()
                                    .w(px(1.0))
                                    .h(px(22.0))
                                    .bg(Palette::BORDER)
                                    .flex_shrink_0(),
                            )
                            .child(hero_stat_column(
                                move || {
                                    SharedString::from(language.get().resolve().compat_feed_label())
                                },
                                move || {
                                    SharedString::from(port_ctrl.compatibility_port().map_or_else(
                                        || "--".to_owned(),
                                        |p| format!("127.0.0.1:{p}"),
                                    ))
                                },
                            )),
                    ),
                ),
        )
        .child(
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
                    if !paused() {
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
                .child(
                    button()
                        .test_id("compat-shield-toggle")
                        .accessibility_label(Some("Toggle Protection".into()))
                        .on_press(move || toggle.toggle_protection())
                        .cursor_pointer()
                        .relative()
                        .w(px(72.0))
                        .h(px(72.0))
                        .rounded_full()
                        .items_center()
                        .justify_center()
                        .transition()
                        .duration(DURATION_FEEDBACK_MS)
                        .active(|s| s.scale(0.94).opacity(0.88))
                        .focus_visible(move |s| {
                            s.ring(px(2.5))
                                .ring_color(move || accent.get().tokens().primary)
                                .ring_offset(px(3.0))
                        })
                        .child(
                            svg_inline(SCALLOP_10_BG)
                                .w(px(72.0))
                                .h(px(72.0))
                                .text_color(move || {
                                    if !paused() {
                                        accent.get().tokens().primary
                                    } else {
                                        Palette::SHIELD_PAUSED
                                    }
                                })
                                .transition_colors()
                                .duration(DURATION_STATE_MS),
                        )
                        .child(
                            view()
                                .absolute()
                                .inset_0()
                                .items_center()
                                .justify_center()
                                .pointer_events(PointerEvents::None)
                                .child(glyph_reactive(
                                    move || {
                                        if paused() { PLAY_SOLID } else { PAUSE_SOLID }
                                    },
                                    22.0,
                                    move || {
                                        if !paused() {
                                            accent.get().tokens().on_primary
                                        } else {
                                            Palette::ON_NEUTRAL
                                        }
                                    },
                                )),
                        ),
                )
                .child(
                    text(move || language.get().resolve().hero_toggle_action(!paused()))
                        .truncate()
                        .text_size(px(Type::CAPTION))
                        .line_height(px(Leading::CAPTION))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || {
                            if !paused() {
                                accent.get().tokens().primary
                            } else {
                                Palette::TEXT_SECONDARY
                            }
                        })
                        .transition_colors()
                        .duration(DURATION_STATE_MS),
                ),
        );

    view()
        .test_id("vpn-compatibility-card")
        .rounded(px(Radius::CARD))
        .border_curve(BorderCurve::Continuous)
        .bg(Palette::CARD)
        .border_1()
        .border_color(move || {
            if paused() {
                Palette::CARD_RING
            } else if error.get().is_some()
                || matches!(
                    status.get(),
                    CompatibilityStatus::Unavailable | CompatibilityStatus::MissingLists
                )
            {
                Palette::AMBER
            } else {
                accent.get().tokens().soft_border
            }
        })
        .border_t_color(Palette::CARD_TOP_EDGE)
        .style_with(|s| s.shadow(hero_shadows(dark())))
        .transition_colors()
        .duration(DURATION_STATE_MS)
        .overflow_hidden()
        .child(hero_split)
        .child(when(
            move || !paused() && engine.get().total_dns_rules() == 0 && !refreshing.get(),
            move || {
                view()
                    .px_4()
                    .pb_4()
                    .child(compat_zero_rules_banner(zero_ctrl.clone()))
            },
        ))
        .child(when(
            move || error.get().is_some(),
            move || {
                let retry = retry.clone();
                view()
                    .px_4()
                    .pb_4()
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

fn compat_zero_rules_banner(ctrl: AppController) -> impl IntoElement {
    let language = ctrl.language;
    let accent = ctrl.accent;
    let starter = ctrl.clone();
    let manage = ctrl;

    tone_tile()
        .bg(Palette::AMBER_SOFT)
        .border_color(Palette::AMBER)
        .gap_2()
        .child(
            view()
                .gap_1()
                .child(
                    text(move || language.get().resolve().compat_zero_rules_title())
                        .text_size(px(Type::LABEL))
                        .line_height(px(Leading::LABEL))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(Palette::AMBER),
                )
                .child(
                    text(move || language.get().resolve().compat_zero_rules_desc())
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
                .gap_2()
                .child(tonal_action_button(
                    move || SharedString::from(language.get().resolve().btn_use_starter_pack()),
                    "Compat Use Starter Pack",
                    accent,
                    move || starter.subscribe_recommended_starter_pack(),
                ))
                .child(surface_action_button(
                    move || SharedString::from(language.get().resolve().btn_manage_rules()),
                    "Compat Open Filters",
                    accent,
                    move || manage.active_tab.set(AppTab::Filters),
                )),
        )
}

/// Open borderless typographic stat cell used in the hero card's 3-column summary strip.
fn hero_stat_column<L, V>(label: L, value: V) -> View
where
    L: Fn() -> SharedString + 'static,
    V: Fn() -> SharedString + 'static,
{
    view()
        .flex_1()
        .min_w(px(0.0))
        .gap(px(2.0))
        .child(
            text(label)
                .truncate()
                .text_size(px(Type::CAPTION))
                .line_height(px(Leading::CAPTION))
                .text_color(Palette::TEXT_MUTED),
        )
        .child(
            text(value)
                .truncate()
                .text_size(px(Type::BODY))
                .line_height(px(Leading::BODY))
                .font_weight(FontWeight::SEMIBOLD)
                .tabular_nums()
                .text_color(Palette::TEXT_PRIMARY),
        )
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
    let subscriptions = ctrl.subscriptions;
    let cache_stats = ctrl.cache_stats;
    let upstream_id = ctrl.upstream_id;
    let custom_sdns = ctrl.custom_sdns_stamp;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let shield_motion = HeroShieldMotion::new(enabled);
    let field_motion = HeroFieldMotion::new(enabled, move || traffic.get().blocked_queries);
    let live_dot_op = live_dot_opacity(enabled);
    let (live_halo_scale, live_halo_op) = live_dot_halo(enabled);
    let proxy_addr = ctrl.system_proxy_addr;
    let system_proxy_active = ctrl.system_proxy_active;
    let requested = ctrl.ios_requested;
    let status_copy = move || {
        let lang = language.get().resolve();
        let active = enabled.get();
        if let Some(next) = requested.get() {
            lang.ios_vpn_transition(next)
        } else if active && !system_proxy_active.get() && proxy_addr.get().is_some() {
            lang.manual_proxy_status()
        } else {
            lang.protection_headline(active)
        }
    };
    let protocol_badge = move || -> SharedString {
        if requested.get().is_some() {
            "VPN".into()
        } else if custom_sdns.with(|s| s.as_ref().is_some_and(|v| !v.trim().is_empty())) {
            "SDNS".into()
        } else {
            let id = upstream_id.get();
            upstream_preset_by_id(&id)
                .map(|p| p.to_protocol().badge())
                .unwrap_or("DoH")
                .into()
        }
    };

    view()
        .test_id("hero-status-card")
        .rounded(px(Radius::CARD))
        .border_curve(BorderCurve::Continuous)
        .bg(Palette::CARD)
        .border_1()
        .border_color(move || {
            if enabled.get() {
                accent.get().tokens().soft_border
            } else {
                Palette::CARD_RING
            }
        })
        .border_t_color(Palette::CARD_TOP_EDGE)
        .style_with(|s| s.shadow(hero_shadows(dark())))
        .transition_colors()
        .duration(DURATION_STATE_MS)
        .overflow_hidden()
        .child(
            view()
                .flex_1()
                .flex_row()
                .items_stretch()
                .child(
                    // Left column: open borderless typography — status row, large active rule focal count, 3-col summary strip.
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .py_4()
                        .pr_3()
                        .style_with(|s| s.pl(px(if is_wide_layout() { 20.0 } else { 16.0 })))
                        .justify_between()
                        .gap_3()
                        .child(
                            view().min_w(px(0.0)).child(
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
                                                    .relative()
                                                    .w(px(12.0))
                                                    .h(px(12.0))
                                                    .flex_shrink_0()
                                                    .items_center()
                                                    .justify_center()
                                                    .child(
                                                        view()
                                                            .absolute()
                                                            .w(px(6.0))
                                                            .h(px(6.0))
                                                            .rounded_full()
                                                            .bg(Palette::RUNNING_DOT)
                                                            .bind_scale(&live_halo_scale)
                                                            .bind_opacity(&live_halo_op),
                                                    )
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
                                                    ),
                                            )
                                            .child(
                                                view().flex_1().min_w(px(0.0)).child(
                                                    text(status_copy)
                                                        .style_when(
                                                            move || {
                                                                !is_ultra_narrow()
                                                                    && !is_large_text()
                                                            },
                                                            |s| s.truncate(),
                                                        )
                                                        .text_size(px(Type::SUBHEAD))
                                                        .line_height(px(Leading::SUBHEAD))
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(Palette::TEXT_PRIMARY),
                                                ),
                                            ),
                                    )
                                    .child(
                                        text(protocol_badge)
                                            .flex_shrink_0()
                                            .text_size(px(Type::CAPTION))
                                            .line_height(px(Leading::CAPTION))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(Palette::TEXT_MUTED),
                                    ),
                            ),
                        )
                        .child(
                            view()
                                .flex_row()
                                .items_baseline()
                                .gap(px(6.0))
                                .child(
                                    text(move || format_count(engine.get().total_dns_rules()))
                                        .text_size(px(26.0))
                                        .line_height(px(30.0))
                                        .letter_spacing(px(-0.45))
                                        .font_weight(FontWeight::BOLD)
                                        .tabular_nums()
                                        .text_color(Palette::TEXT_PRIMARY),
                                )
                                .child(
                                    text(move || language.get().resolve().active_rules_label())
                                        .truncate()
                                        .text_size(px(Type::LABEL))
                                        .line_height(px(Leading::LABEL))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(Palette::TEXT_SECONDARY),
                                ),
                        )
                        .child(
                            view().gap_2().child(divider()).child(
                                view()
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .child(hero_stat_column(
                                        move || {
                                            SharedString::from(
                                                language.get().resolve().hero_stat_lists(),
                                            )
                                        },
                                        move || {
                                            subscriptions.with(|subs| {
                                                // Switch state only — see
                                                // `SubscriptionRow::count_contributing` for the
                                                // stricter "active" figure in the overview card.
                                                SharedString::from(format!(
                                                    "{}/{}",
                                                    SubscriptionRow::count_switched_on(subs),
                                                    subs.len()
                                                ))
                                            })
                                        },
                                    ))
                                    .child(
                                        view()
                                            .w(px(1.0))
                                            .h(px(22.0))
                                            .bg(Palette::BORDER)
                                            .flex_shrink_0(),
                                    )
                                    .child(hero_stat_column(
                                        move || {
                                            SharedString::from(
                                                language.get().resolve().hero_stat_cache(),
                                            )
                                        },
                                        move || {
                                            let c = cache_stats.get();
                                            let total = c.hits + c.misses;
                                            if let Some(pct) = (c.hits * 100).checked_div(total) {
                                                SharedString::from(format!(
                                                    "{} · {}%",
                                                    format_count(c.entries),
                                                    pct
                                                ))
                                            } else {
                                                SharedString::from(format_count(c.entries))
                                            }
                                        },
                                    ))
                                    .child(
                                        view()
                                            .w(px(1.0))
                                            .h(px(22.0))
                                            .bg(Palette::BORDER)
                                            .flex_shrink_0(),
                                    )
                                    .child(hero_stat_column(
                                        move || {
                                            SharedString::from(
                                                language.get().resolve().hero_stat_memory(),
                                            )
                                        },
                                        move || {
                                            let (v, u) = format_bytes_parts(
                                                engine.get().estimated_memory_bytes as u64,
                                            );
                                            SharedString::from(format!("{v} {u}"))
                                        },
                                    )),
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
                                .child(hero_field_canvas(
                                    accent,
                                    enabled,
                                    shield_motion,
                                    field_motion,
                                ))
                                .child(
                                    view()
                                        .w(px(72.0))
                                        .h(px(72.0))
                                        .items_center()
                                        .justify_center()
                                        .pointer_events(PointerEvents::None)
                                        .accessibility_elements_hidden(true)
                                        .bind_scale(&shield_motion.scallop_scale)
                                        .child(
                                            view()
                                                .items_center()
                                                .justify_center()
                                                .bind_scale(&field_motion.intercept_scale)
                                                .child(hero_morph_glyph(accent, shield_motion)),
                                        ),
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

fn stroke_pulse_ring(
    p: Painter,
    center: f32,
    radius: &AnimatedNode,
    alpha: &AnimatedNode,
    width: impl Into<CanvasArg>,
    color: Hsla,
) -> Painter {
    p.save()
        .global_alpha(alpha)
        .stroke_style(color)
        .line_width(width)
        .begin_path()
        .arc(center, center, radius, 0.0, TAU)
        .stroke()
        .restore()
}

/// Foreground-gated native canvas drawing the 72×72 10-lobe scalloped seal (Option A —
/// Prism Detent & Kinetic Morph), clipped diagonal sheen, counter-detent inner bezel
/// with 4 compass notches, soft active bay glow, and transient toggle/intercept rings.
fn hero_field_canvas(
    accent: Signal<crate::state::ThemeAccent>,
    enabled: Signal<bool>,
    shield_motion: HeroShieldMotion,
    field_motion: HeroFieldMotion,
) -> impl IntoElement {
    const SIZE: f32 = 128.0;
    const CENTER: f32 = 64.0;
    const OFFSET: f32 = (SIZE - 72.0) * 0.5;
    const SEAL_SCALE: f32 = 72.0 / 80.0;
    const DEG_TO_RAD: f32 = TAU / 360.0;
    const COMPASS_ANGLES: [f32; 4] = [0.0, TAU * 0.25, TAU * 0.5, TAU * 0.75];

    let scallop_path = svg_path(SCALLOP_10_PATH);

    canvas(move || {
        let _ = dark();
        let active = enabled.get();
        let tok = accent.get().tokens();
        let primary = canvas_color(tok.primary, 1.0);
        let glow = canvas_color(tok.aurora_glow, 1.0);
        let white_ink = canvas_color(Palette::ON_NEUTRAL, 1.0);

        let seal_fill = shield_motion
            .seal_progress
            .interpolate_colors(&[0.0, 1.0], &[Palette::SHIELD_PAUSED, tok.primary]);

        let ambient_grad = CanvasGradient::radial(
            point(px(CENTER), px(CENTER)),
            px(2.0),
            point(px(CENTER), px(CENTER)),
            px(46.0),
        )
        .add_color_stop(Percentage(0.0), canvas_color(tok.primary, 0.18))
        .add_color_stop(Percentage(0.55), canvas_color(tok.primary, 0.05))
        .add_color_stop(Percentage(1.0), canvas_color(tok.primary, 0.0));

        let sheen_grad =
            CanvasGradient::linear(point(px(-20.0), px(-42.0)), point(px(20.0), px(42.0)))
                .add_color_stop(Percentage(0.0), canvas_color(Palette::ON_NEUTRAL, 0.0))
                .add_color_stop(Percentage(0.5), canvas_color(Palette::ON_NEUTRAL, 0.44))
                .add_color_stop(Percentage(1.0), canvas_color(Palette::ON_NEUTRAL, 0.0));

        let pulse1_r = field_motion
            .pulse1_progress
            .interpolate(&[0.0, 1.0], &[31.0, 52.0]);
        let pulse1_a = field_motion
            .pulse1_progress
            .interpolate(&[0.0, 0.02, 1.0], &[0.0, 0.42, 0.0]);
        let pulse1_w = field_motion
            .pulse1_progress
            .interpolate(&[0.0, 1.0], &[2.2, 0.8]);

        let pulse2_r = field_motion
            .pulse2_progress
            .interpolate(&[0.0, 1.0], &[31.0, 57.0]);
        let pulse2_a = field_motion
            .pulse2_progress
            .interpolate(&[0.0, 0.02, 1.0], &[0.0, 0.25, 0.0]);

        let intercept_r = field_motion
            .intercept_progress
            .interpolate(&[0.0, 1.0], &[33.0, 55.0]);
        let intercept_a = field_motion
            .intercept_progress
            .interpolate(&[0.0, 0.02, 1.0], &[0.0, 0.48, 0.0]);

        let sheen_x = field_motion
            .sheen_progress
            .interpolate(&[0.0, 1.0], &[-58.0, 58.0]);
        let sheen_a = field_motion
            .sheen_progress
            .interpolate(&[0.0, 0.04, 0.94, 1.0], &[0.0, 1.0, 1.0, 0.0]);

        let notch_a = shield_motion
            .seal_progress
            .interpolate(&[0.0, 1.0], &[0.14, 0.45]);

        let scallop_rad = shield_motion.scallop_rotate.mul(DEG_TO_RAD);
        let bezel_rad = shield_motion.inner_bezel_rotate.mul(DEG_TO_RAD);

        let mut p = Painter::new()
            .save()
            .global_alpha(&field_motion.ambient_glow)
            .fill_style(ambient_grad)
            .begin_path()
            .arc(CENTER, CENTER, 46.0, 0.0, TAU)
            .fill()
            .restore();

        p = stroke_pulse_ring(p, CENTER, &pulse1_r, &pulse1_a, &pulse1_w, primary);
        p = stroke_pulse_ring(p, CENTER, &pulse2_r, &pulse2_a, 1.2, glow);
        p = stroke_pulse_ring(p, CENTER, &intercept_r, &intercept_a, 2.0, primary);

        p = p
            .save()
            .translate(CENTER, CENTER)
            .scale(&shield_motion.scallop_scale, &shield_motion.scallop_scale)
            .scale(&field_motion.intercept_scale, &field_motion.intercept_scale)
            .save()
            .rotate(&scallop_rad)
            .scale(SEAL_SCALE, SEAL_SCALE)
            .translate(-40.0, -40.0)
            .save()
            .fill_style(&seal_fill);

        if active {
            p = p.shadow(
                canvas_color(tok.primary, 0.28),
                px(14.0),
                point(px(0.0), px(4.0)),
            );
        }

        p = p
            .fill_path(&scallop_path, FillRule::NonZero)
            .restore()
            .save()
            .clip_path(&scallop_path, FillRule::NonZero)
            .global_alpha(&sheen_a)
            .translate(40.0, 40.0)
            .translate(&sheen_x, 0.0)
            .fill_style(sheen_grad)
            .fill_rect(-22.0, -44.0, 44.0, 88.0)
            .restore()
            .restore()
            .save()
            .rotate(&bezel_rad)
            .stroke_style(white_ink)
            .save()
            .global_alpha(&shield_motion.rim_opacity)
            .line_width(1.25)
            .begin_path()
            .arc(0.0, 0.0, 21.5, 0.0, TAU)
            .stroke()
            .restore()
            .save()
            .global_alpha(&notch_a)
            .line_width(1.4)
            .line_cap(LineCap::Round);

        for ang in COMPASS_ANGLES {
            let (sin_a, cos_a) = ang.sin_cos();
            p = p
                .begin_path()
                .move_to(cos_a * 19.2, sin_a * 19.2)
                .line_to(cos_a * 22.8, sin_a * 22.8)
                .stroke();
        }

        p.restore().restore().restore()
    })
    .absolute()
    .left(px(-OFFSET))
    .top(px(-OFFSET))
    .w(px(SIZE))
    .h(px(SIZE))
    .pointer_events(PointerEvents::None)
    .accessibility_elements_hidden(true)
}

/// Morphing Play <-> Pause vector icon rendered natively on the UI thread via `glyph_morph`.
fn hero_morph_glyph(
    accent: Signal<crate::state::ThemeAccent>,
    shield_motion: HeroShieldMotion,
) -> impl IntoElement {
    const SIZE: f32 = 24.0;
    const CENTER: f32 = 12.0;

    fn trace_morph_quad(
        mut p: Painter,
        morph: AnimatedValue,
        corners: [((f32, f32), (f32, f32)); 4],
    ) -> Painter {
        for (idx, ((x0, y0), (x1, y1))) in corners.into_iter().enumerate() {
            let x = morph.interpolate(&[0.0, 1.0], &[CENTER + x0, CENTER + x1]);
            let y = morph.interpolate(&[0.0, 1.0], &[CENTER + y0, CENTER + y1]);
            p = if idx == 0 {
                p.begin_path().move_to(&x, &y)
            } else {
                p.line_to(&x, &y)
            };
        }
        p.close_path().stroke().fill()
    }

    view()
        .items_center()
        .justify_center()
        .pointer_events(PointerEvents::None)
        .accessibility_elements_hidden(true)
        .bind_scale(&shield_motion.glyph_scale)
        .bind_rotate(&shield_motion.glyph_rotate)
        .bind_opacity(&shield_motion.glyph_opacity)
        .child(
            canvas(move || {
                let _ = dark();
                let tok = accent.get().tokens();
                let paint = shield_motion
                    .glyph_morph
                    .interpolate_colors(&[0.0, 1.0], &[Palette::ON_NEUTRAL, tok.on_primary]);

                let p = Painter::new()
                    .fill_style(&paint)
                    .stroke_style(&paint)
                    .line_width(1.8)
                    .line_cap(LineCap::Round)
                    .line_join(LineJoin::Round);

                let p = trace_morph_quad(
                    p,
                    shield_motion.glyph_morph,
                    [
                        ((-4.0, -5.6), (-4.5, -5.8)),
                        ((1.1, -2.8), (-2.3, -5.8)),
                        ((1.1, 2.8), (-2.3, 5.8)),
                        ((-4.0, 5.6), (-4.5, 5.8)),
                    ],
                );
                trace_morph_quad(
                    p,
                    shield_motion.glyph_morph,
                    [
                        ((0.8, -2.9), (2.3, -5.8)),
                        ((6.2, -0.15), (4.5, -5.8)),
                        ((6.2, 0.15), (4.5, 5.8)),
                        ((0.8, 2.9), (2.3, 5.8)),
                    ],
                )
            })
            .w(px(SIZE))
            .h(px(SIZE))
            .accessibility_elements_hidden(true),
        )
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
    let pairing = ctrl.mobile_pairing;
    let is_desktop = ctrl.platform.is_desktop;
    let compat_active = move || {
        !is_desktop
            && pairing.with(|p| {
                p.as_ref()
                    .is_some_and(|p| p.mode != CompatibilityMode::LocalVpn)
            })
    };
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
                    let i = idx.min(TELEMETRY_WAVE_BUCKETS - 1);
                    let bx = xs[i];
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
                        .arc(bx, &wave_motion.allowed_y[i], 3.5, 0.0, TAU)
                        .fill()
                        .stroke()
                        .fill_style(card_center)
                        .stroke_style(blocked_stroke)
                        .line_width(2.2)
                        .begin_path()
                        .arc(bx, &wave_motion.blocked_y[i], 4.2, 0.0, TAU)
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
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(glyph(ICON_GAUGE, 16.0, Palette::TEXT_SECONDARY))
                        .child(
                            text(move || {
                                SharedString::from(language.get().resolve().shield_activity_title())
                            })
                            .text_size(px(Type::SUBHEAD))
                            .line_height(px(Leading::SUBHEAD))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(Palette::TEXT_PRIMARY),
                        ),
                )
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
                                let lang = language.get().resolve();
                                let blocked = traffic.get().blocked_queries;
                                if compat_active() && blocked == 0 {
                                    lang.compat_activity_hint()
                                } else {
                                    lang.data_saved_hint(blocked)
                                }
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
    let pairing = ctrl.mobile_pairing;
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
    let copy_ctrl = ctrl.clone();
    let p1_ctrl = ctrl.clone();
    let p2_ctrl = ctrl.clone();
    let p3_ctrl = ctrl;

    let compat_active = move || {
        !is_desktop
            && pairing.with(|p| {
                p.as_ref()
                    .is_some_and(|p| p.mode != CompatibilityMode::LocalVpn)
            })
    };
    let compat_sharing = move || {
        !is_desktop
            && pairing.with(|p| {
                p.as_ref()
                    .is_some_and(|p| p.mode == CompatibilityMode::Sharing)
            })
    };

    let dns_engine_active = move || enabled.get() && cname_enabled.get();
    let url_sources_active = move || {
        (enabled.get() || compat_sharing())
            && subs
                .get()
                .iter()
                .any(|r| r.enabled && (r.rule_count > 0 || r.synced_live))
    };
    let custom_rules_active =
        move || (enabled.get() || compat_sharing()) && !user_rules.get().is_empty();

    card()
        .test_id("protection-overview-card")
        .gap_3()
        .child(
            view()
                .gap_2()
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(card_header_accent(
                            ICON_SHIELD,
                            move || {
                                SharedString::from(
                                    language.get().resolve().protection_overview_title(),
                                )
                            },
                            accent,
                        ))
                        .child(tonal_action_button(
                            move || SharedString::from(language.get().resolve().btn_manage_rules()),
                            "Open Filter Rules",
                            accent,
                            move || {
                                jump_ctrl.active_tab.set(AppTab::Filters);
                            },
                        )),
                )
                // Keep to one concise line (plus the inline copy chip when manual proxy routing
                // applies) so the 46% left Bento column stays balanced and single-line on desktop.
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .min_h(px(22.0))
                        .child(
                            text(move || {
                                let lang = language.get().resolve();
                                if is_desktop {
                                    if !enabled.get() {
                                        lang.desktop_proxy_paused_note().to_owned()
                                    } else if let Some(addr) = sys_proxy_addr.get() {
                                        if sys_proxy_active.get()
                                            || chained_upstream.get().is_some()
                                        {
                                            lang.fmt_desktop_proxy_route(
                                                &addr,
                                                chained_upstream.get().as_deref(),
                                            )
                                        } else {
                                            lang.desktop_proxy_manual_note().to_owned()
                                        }
                                    } else {
                                        lang.desktop_proxy_starting_note().to_owned()
                                    }
                                } else if compat_active() {
                                    lang.compat_overview_note().to_owned()
                                } else {
                                    lang.simple_platform_note(platform_os).to_owned()
                                }
                            })
                            .flex_1()
                            .min_w(px(0.0))
                            .text_size(px(Type::LABEL))
                            .line_height(px(Leading::LABEL))
                            .text_pretty()
                            .text_color(Palette::TEXT_SECONDARY),
                        )
                        .child(when(
                            // Manual routing: an existing proxy owns the system proxy, or AdShield
                            // never took it over. Either way the address has to be pasted by hand.
                            move || {
                                is_desktop
                                    && enabled.get()
                                    && sys_proxy_addr.get().is_some()
                                    && (chained_upstream.get().is_some() || !sys_proxy_active.get())
                            },
                            move || {
                                let copy = copy_ctrl.clone();
                                inline_copy_chip(
                                    move || {
                                        let addr = sys_proxy_addr.get().unwrap_or_default();
                                        SharedString::from(format!(
                                            "{} {addr}",
                                            language.get().resolve().browser_proxy_chip_label()
                                        ))
                                    },
                                    move || {
                                        SharedString::from(language.get().resolve().btn_copied())
                                    },
                                    "Copy Browser Proxy Address",
                                    accent,
                                    move || copy.copy_browser_proxy_addr(),
                                )
                            },
                        )),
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
                        view()
                            .test_id("no-rules-cta-banner")
                            .gap_2()
                            .px_3()
                            .py_3()
                            .rounded(px(Radius::INPUT))
                            .border_curve(BorderCurve::Continuous)
                            .bg(move || accent.get().tokens().soft)
                            .border_1()
                            .border_color(move || accent.get().tokens().soft_border)
                            .child(
                                view()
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
                                    .w_full()
                                    .flex_row()
                                    .flex_wrap()
                                    .items_center()
                                    .justify_end()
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
                                    )),
                            )
                    },
                )),
        )
        .child(
            view()
                .child(shield_pillar_row(
                    ICON_LOCK,
                    move || {
                        SharedString::from(language.get().resolve().shield_pillar_encrypted_dns())
                    },
                    move || {
                        let lang = language.get().resolve();
                        SharedString::from(if compat_sharing() {
                            lang.compat_dns_via_vpn_badge()
                        } else {
                            lang.status_pill(dns_engine_active())
                        })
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
                    ICON_GLOBE,
                    move || {
                        SharedString::from(language.get().resolve().shield_pillar_url_sources())
                    },
                    move || {
                        let list = subs.get();
                        // Only sources that actually contribute rules count as active here,
                        // which is stricter than the hero card's switch count.
                        let active = SubscriptionRow::count_contributing(&list);
                        SharedString::from(
                            language
                                .get()
                                .resolve()
                                .fmt_pillar_sources_badge(active, list.len()),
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
                    ICON_SLIDERS,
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
    icon_svg: &'static str,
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
        .min_h(px(46.0))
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
                .gap_3()
                .child(
                    view()
                        .w(px(30.0))
                        .h(px(30.0))
                        .rounded(px(Radius::MICRO))
                        .border_curve(BorderCurve::Continuous)
                        .flex_shrink_0()
                        .bg(move || {
                            if active() {
                                Palette::ALLOWED_SOFT
                            } else {
                                Palette::TONE
                            }
                        })
                        .border_1()
                        .border_color(move || {
                            if active() {
                                Palette::ALLOWED_SOFT
                            } else {
                                Palette::TONE_BORDER
                            }
                        })
                        .transition_colors()
                        .duration(DURATION_STATE_MS)
                        .items_center()
                        .justify_center()
                        .child(glyph(icon_svg, 15.0, move || {
                            if active() {
                                Palette::ALLOWED
                            } else {
                                Palette::TEXT_MUTED
                            }
                        })),
                )
                .child(
                    view().flex_1().min_w(px(0.0)).child(
                        text(label)
                            .truncate()
                            .text_size(px(Type::BODY))
                            .font_weight(FontWeight::MEDIUM)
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
                    status_text,
                    move || {
                        if active() {
                            Palette::ALLOWED
                        } else {
                            Palette::TEXT_MUTED
                        }
                    },
                    move || {
                        if active() {
                            Palette::ALLOWED_SOFT
                        } else {
                            Palette::TONE
                        }
                    },
                ))
                .child(glyph(ICON_CHEVRON_RIGHT, 14.0, Palette::TEXT_MUTED)),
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
    let pairing = ctrl.mobile_pairing;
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

    let compat_sharing = move || {
        pairing.with(|p| {
            p.as_ref()
                .is_some_and(|p| p.mode == CompatibilityMode::Sharing)
        })
    };
    let step1_done = move || (enabled.get() || compat_sharing()) && consent.get();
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
    let progress_ratio = animated_ratio(move || done_count() as f32 / 3.0);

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
                .child(card_header_accent(
                    ICON_SHIELD,
                    move || SharedString::from(language.get().resolve().onboarding_title()),
                    accent,
                ))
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
            view()
                .h(px(5.0))
                .w_full()
                .rounded_full()
                .bg(Palette::TONE)
                .overflow_hidden()
                .flex_row()
                .child(
                    view()
                        .h_full()
                        .w_full()
                        .rounded_full()
                        .origin_left()
                        .style_with(move |s| {
                            let tok = accent.get().tokens();
                            if all_done() {
                                s.bg_gradient_none().bg(Palette::ALLOWED)
                            } else {
                                s.bg(tok.primary)
                                    .bg_linear_to_r()
                                    .gradient_from(tok.primary)
                                    .gradient_to(tok.aurora_glow)
                            }
                        })
                        .transition_colors()
                        .duration(DURATION_STATE_MS)
                        .bind_transform(TransformKind::ScaleX, &progress_ratio),
                ),
        )
        .child(
            view()
                .gap_2()
                .child(onboarding_step_tile(
                    "onboarding-step-1",
                    move || SharedString::from(language.get().resolve().onboarding_step1_title()),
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
                                    .child(adaptive_icon_action_button_busy(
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
                                        move || {
                                            if step1_done() && !step2_done() {
                                                ActionTone::Primary
                                            } else {
                                                ActionTone::Tonal
                                            }
                                        },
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
                                    .child(surface_action_button(
                                        move || {
                                            SharedString::from(
                                                language.get().resolve().btn_custom_url(),
                                            )
                                        },
                                        "Add Custom Filter URL",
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
                                adaptive_action_button(
                                    move || {
                                        SharedString::from(
                                            language.get().resolve().btn_test_tracker(),
                                        )
                                    },
                                    "Test Sample Tracker Domain",
                                    move || {
                                        if step1_done() && step2_done() && !step3_done() {
                                            ActionTone::Primary
                                        } else {
                                            ActionTone::Tonal
                                        }
                                    },
                                    accent,
                                    move || tc.run_onboarding_sample_test(),
                                )
                            },
                        ))
                        .child(when(step3_done, move || {
                            let mc = more_tests_ctrl.clone();
                            surface_action_button(
                                move || {
                                    SharedString::from(
                                        language.get().resolve().btn_open_inspector(),
                                    )
                                },
                                "Open Rule Inspector",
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
                                                        let active =
                                                            enabled.get() || compat_sharing();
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
    status_label: impl IntoReactive<SharedString>,
    is_done: impl Fn() -> bool + Copy + 'static,
    is_active: impl Fn() -> bool + Copy + 'static,
    accent: Signal<crate::state::ThemeAccent>,
    actions: View,
    detail: View,
) -> View {
    tone_tile()
        .test_id(test_id)
        .bg(move || {
            if is_active() {
                accent.get().tokens().soft
            } else {
                Palette::TONE
            }
        })
        .border_color(move || {
            if is_active() {
                accent.get().tokens().soft_border
            } else if is_done() {
                Palette::ALLOWED_SOFT
            } else {
                Palette::TONE_BORDER
            }
        })
        .transition_colors()
        .duration(DURATION_STATE_MS)
        .gap_2()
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
                                .w(px(20.0))
                                .h(px(20.0))
                                .rounded_full()
                                .flex_shrink_0()
                                .items_center()
                                .justify_center()
                                .bg(move || {
                                    if is_done() {
                                        Palette::ALLOWED_SOFT
                                    } else if is_active() {
                                        Palette::CARD
                                    } else {
                                        Palette::BORDER
                                    }
                                })
                                .border_1()
                                .border_color(move || {
                                    if is_done() {
                                        Palette::ALLOWED_SOFT
                                    } else if is_active() {
                                        accent.get().tokens().soft_border
                                    } else {
                                        AdaptiveColor::TRANSPARENT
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
                .child(
                    view()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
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
                        ))
                        .child(actions),
                ),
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
    let pairing = ctrl.mobile_pairing;
    let compat_active = move || {
        pairing.with(|p| {
            p.as_ref()
                .is_some_and(|p| p.mode != CompatibilityMode::LocalVpn)
        })
    };

    when(
        move || {
            is_mobile
                && !compat_active()
                && (!dismissed.get() || (is_android && private_dns.get().is_some()))
        },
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
    let active_tab = ctrl.active_tab;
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
                .child(card_header_accent(
                    ICON_BELL,
                    move || SharedString::from(language.get().resolve().mobile_bg_guide_title()),
                    accent,
                ))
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
        // iOS on-demand reconnect is configured in the mobile background settings.
        .child(when(
            move || is_ios,
            move || {
                mobile_guide_step_row(
                    move || {
                        SharedString::from(language.get().resolve().mobile_toggle_silent_bg_title())
                    },
                    move || {
                        SharedString::from(
                            language
                                .get()
                                .resolve()
                                .mobile_toggle_silent_bg_desc(is_ios),
                        )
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
                    move || active_tab.set(AppTab::Settings),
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
    let dot_done_bg = is_done.clone();
    let dot_warn_bg = is_warn.clone();
    let dot_done_check = is_done.clone();
    let dot_done_dot = is_done.clone();
    let dot_warn_dot = is_warn.clone();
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
                                .w(px(20.0))
                                .h(px(20.0))
                                .rounded_full()
                                .flex_shrink_0()
                                .items_center()
                                .justify_center()
                                .bg(move || {
                                    if dot_done_bg() {
                                        Palette::ALLOWED_SOFT
                                    } else if dot_warn_bg() {
                                        Palette::AMBER_SOFT
                                    } else {
                                        accent.get().tokens().soft
                                    }
                                })
                                .child(when(
                                    move || dot_done_check(),
                                    move || glyph(ICON_CHECK, 11.0, Palette::ALLOWED),
                                ))
                                .child(when(
                                    move || !dot_done_dot(),
                                    move || {
                                        let w = dot_warn_dot.clone();
                                        view().w(px(7.0)).h(px(7.0)).rounded_full().bg(move || {
                                            if w() {
                                                Palette::AMBER
                                            } else {
                                                accent.get().tokens().primary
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
                .child(surface_action_button(cta_label, cta_a11y, accent, on_press)),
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
                    let detail_ctrl = override_ctrl.clone();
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
                                .border_color(move || {
                                    if last_inspection
                                        .get()
                                        .is_some_and(|r| r.outcome.is_blocked())
                                    {
                                        Palette::BLOCKED
                                    } else {
                                        Palette::ALLOWED
                                    }
                                })
                                .transition_colors()
                                .duration(DURATION_STATE_MS)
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
                                                        .font_family(FONT_MONO)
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
                                                        semantic_pill_button(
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
                                                            move || {
                                                                if last_inspection
                                                                    .get()
                                                                    .is_some_and(|r| {
                                                                        r.outcome.is_blocked()
                                                                    })
                                                                {
                                                                    SemanticTone::Allow
                                                                } else {
                                                                    SemanticTone::Block
                                                                }
                                                            },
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
                                        let active = detail_ctrl.is_rule_filtering_active();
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
