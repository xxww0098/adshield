//! Activity tab: live searchable in-memory DNS query stream with pill filter tabs,
//! top blocked summary chips, leading monogram badges, and one-tap Allow / Block actions.

use nsh_base::button;
use nsh_core::{TransformKind, prelude::*};

use crate::{
    state::{
        AppController, DomainHitCount, LogFilter, QueryLogEntry, QueryOutcome,
        format_query_log_detail,
    },
    ui::{
        icons::{
            ICON_BRANCH, ICON_CHECK, ICON_CLOSE, ICON_PULSE, ICON_SEARCH, ICON_SHIELD, ICON_TRASH,
            glyph,
        },
        motion::{DURATION_FEEDBACK_MS, animated_ratio, reveal_on_mount},
        theme::{
            Leading, PAGE_MAX_WIDTH, PROSE_MAX_WIDTH, Palette, Radius, SegmentPos, SemanticTone,
            Space, Tracking, Type, action_button, badge, card, card_header_accent, card_shadows,
            connected_segment, divider, empty_state_emblem, empty_state_muted_tile, gutter_px,
            is_bento_layout, is_compact_height, is_large_text, is_ultra_narrow, is_wide_layout,
            page_scroll_body, quiet_danger_icon_button, semantic_pill_button, text_input,
        },
    },
};

fn log_filter_controls(ctrl: AppController) -> impl IntoElement {
    let filter_ctrl = ctrl.clone();
    let filter_clear_ctrl = ctrl.clone();
    let log_filter = ctrl.log_filter;
    let search_sig = ctrl.log_search;
    let accent = ctrl.accent;
    let language = ctrl.language;

    view()
        .style_when(is_wide_layout, |s| s.flex_row().items_center().gap_3())
        .style_when(move || !is_wide_layout(), |s| s.gap_2())
        .child(
            view()
                .flex_1()
                .min_w(px(0.0))
                .h(px(44.0))
                .px_3()
                .rounded(px(Radius::INPUT))
                .border_curve(BorderCurve::Continuous)
                .border_1()
                .border_color(Palette::TONE_BORDER)
                .bg(Palette::SURFACE_ALT)
                .flex_row()
                .items_center()
                .gap_2()
                .child(glyph(ICON_SEARCH, 15.0, Palette::TEXT_MUTED))
                .child(
                    text_input(
                        ctrl.log_search,
                        move || language.get().resolve().log_search_placeholder().to_owned(),
                        "Search Query Log",
                        |_: &str| {},
                    )
                    .h(px(40.0))
                    .px_0()
                    .bg(AdaptiveColor::TRANSPARENT)
                    .border_none()
                    .focus(|s| {
                        s.bg(AdaptiveColor::TRANSPARENT)
                            .border_color(AdaptiveColor::TRANSPARENT)
                            .ring(px(0.0))
                    }),
                )
                .child(when(
                    move || !search_sig.get().is_empty(),
                    move || {
                        button()
                            .accessibility_label(Some("Clear log search".into()))
                            .on_press(move || search_sig.set(String::new()))
                            .cursor_pointer()
                            .w(px(24.0))
                            .h(px(24.0))
                            .hit_slop(EdgeInsets::all(px(8.0)))
                            .rounded_full()
                            .bg(Palette::CARD)
                            .border_1()
                            .border_color(Palette::CARD_RING)
                            .items_center()
                            .justify_center()
                            .transition()
                            .duration(DURATION_FEEDBACK_MS)
                            .hover(|s| s.bg(Palette::CARD_HOVER))
                            .active(|s| s.scale(0.92).opacity(0.8))
                            .child(glyph(ICON_CLOSE, 11.0, Palette::TEXT_MUTED))
                    },
                )),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    view()
                        .flex_row()
                        .gap_1()
                        .style_when(is_wide_layout, |s| s.w(px(300.0)).flex_shrink_0())
                        .style_when(move || !is_wide_layout(), |s| s.flex_1().min_w(px(0.0)))
                        .children(
                            [
                                (LogFilter::All, "All", SegmentPos::First),
                                (LogFilter::Blocked, "Blocked", SegmentPos::Middle),
                                (LogFilter::Allowed, "Allowed", SegmentPos::Last),
                            ]
                            .into_iter()
                            .map(move |(kind, a11y, pos)| {
                                let set_filter = filter_ctrl.log_filter;
                                connected_segment(
                                    None,
                                    move || {
                                        SharedString::from(
                                            language.get().resolve().log_filter_label(kind),
                                        )
                                    },
                                    format!("Filter log {a11y}"),
                                    pos,
                                    move || log_filter.get() == kind,
                                    accent,
                                    move || set_filter.set(kind),
                                )
                            }),
                        ),
                )
                .child(quiet_danger_icon_button(
                    ICON_TRASH,
                    "Clear Query Log",
                    accent,
                    move || filter_clear_ctrl.request_clear_query_log(),
                )),
        )
}

/// Renders the live in-memory DNS query Activity screen.
pub fn activity_screen(ctrl: AppController) -> impl IntoElement {
    let wide_controls_ctrl = ctrl.clone();
    let compact_controls_ctrl = ctrl.clone();
    let enable_logging_ctrl = ctrl.clone();
    let top_blocked = ctrl.top_blocked;
    let logging_enabled = ctrl.query_logging_enabled;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let rows_ctrl = ctrl.clone();
    let has_rows_ctrl = ctrl.clone();
    let reset_filter_ctrl = ctrl.clone();
    let empty_action_ctrl = ctrl.clone();
    let has_logs = ctrl.logs;
    let is_desktop = ctrl.platform.is_desktop;
    let har_enabled = ctrl.har_recording_enabled;

    let stream_ctrl = ctrl.clone();
    let inspector_ctrl = ctrl.clone();
    let inspector_needed = move || !logging_enabled.get() || !top_blocked.get().is_empty();

    let paused_banner = move |c: AppController| {
        when(
            move || !logging_enabled.get(),
            move || {
                let enable_ctrl = c.clone();
                let (op, ty) = reveal_on_mount(5.0, 180.0);
                card()
                    .test_id("logging-paused-banner")
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .flex_wrap()
                    .gap_3()
                    .bg(Palette::AMBER_SOFT)
                    .border_color(Palette::AMBER)
                    .bind_opacity(&op)
                    .bind_translate_y(&ty)
                    .child(
                        view()
                            .flex_1()
                            .min_w(px(180.0))
                            .flex_row()
                            .items_center()
                            .gap_3()
                            .child(
                                view()
                                    .w(px(32.0))
                                    .h(px(32.0))
                                    .rounded(px(Radius::CHIP))
                                    .border_curve(BorderCurve::Continuous)
                                    .bg(Palette::CARD)
                                    .border_1()
                                    .border_color(Palette::CARD_RING)
                                    .items_center()
                                    .justify_center()
                                    .flex_shrink_0()
                                    .child(glyph(ICON_PULSE, 16.0, Palette::AMBER)),
                            )
                            .child(
                                view()
                                    .flex_1()
                                    .min_w(px(0.0))
                                    .gap_1()
                                    .child(
                                        text(move || {
                                            language.get().resolve().activity_logging_paused_title()
                                        })
                                        .text_size(px(Type::BODY))
                                        .line_height(px(Leading::BODY))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(Palette::AMBER),
                                    )
                                    .child(
                                        text(move || {
                                            language.get().resolve().activity_logging_paused_desc()
                                        })
                                        .max_w(px(PROSE_MAX_WIDTH))
                                        .text_size(px(Type::LABEL))
                                        .line_height(px(Leading::LABEL))
                                        .text_pretty()
                                        .text_color(Palette::TEXT_SECONDARY),
                                    ),
                            ),
                    )
                    .child(action_button(
                        move || SharedString::from(language.get().resolve().btn_enable_logging()),
                        "Enable Activity Logging",
                        true,
                        accent,
                        move || enable_ctrl.toggle_query_logging(),
                    ))
            },
        )
    };

    let top_blocked_card = move |c: AppController| {
        when(
            move || !top_blocked.get().is_empty(),
            move || {
                let (op, ty) = reveal_on_mount(5.0, 180.0);
                let search_root = c.log_search;
                card()
                    .gap_2()
                    .bind_opacity(&op)
                    .bind_translate_y(&ty)
                    .child(card_header_accent(
                        ICON_PULSE,
                        move || SharedString::from(language.get().resolve().top_blocked_title()),
                        accent,
                    ))
                    .child(view().flex_row().flex_wrap().gap_2().child(each(
                        top_blocked,
                        |item: &DomainHitCount| item.domain.clone(),
                        move |item_sig, _| {
                            let search_sig = search_root;
                            let dom = item_sig.get_untracked().domain;
                            let label_dom = dom.clone();
                            let sel_dom = dom.clone();
                            let hover_dom = dom.clone();
                            button()
                                .accessibility_label(Some(format!("Filter by {label_dom}").into()))
                                .on_press(move || {
                                    if search_sig.get_untracked() == dom {
                                        search_sig.set(String::new());
                                    } else {
                                        search_sig.set(dom.clone());
                                    }
                                })
                                .cursor_pointer()
                                .min_h(px(36.0))
                                .hit_slop(EdgeInsets::all(px(6.0)))
                                .max_w(px(250.0))
                                .px_2()
                                .py_1()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .rounded_full()
                                .bg(Palette::BLOCKED_SOFT)
                                .border_1()
                                .border_color(move || {
                                    if search_sig.get() == sel_dom {
                                        Palette::BLOCKED
                                    } else {
                                        Palette::CARD_RING
                                    }
                                })
                                .transition()
                                .duration(DURATION_FEEDBACK_MS)
                                .hover(move |s| {
                                    let hd = hover_dom.clone();
                                    s.border_color(move || {
                                        if search_sig.get() == hd {
                                            Palette::BLOCKED
                                        } else {
                                            Palette::BORDER
                                        }
                                    })
                                })
                                .active(|s| s.scale(0.96).opacity(0.84))
                                .focus_visible(move |s| {
                                    s.ring(px(2.0))
                                        .ring_color(move || accent.get().tokens().primary)
                                })
                                .child(
                                    view().flex_shrink(1.0).min_w(px(0.0)).child(
                                        text(move || item_sig.get().domain)
                                            .truncate()
                                            .text_size(px(Type::CAPTION))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(Palette::BLOCKED),
                                    ),
                                )
                                .child(
                                    view()
                                        .px_2()
                                        .py(px(1.5))
                                        .rounded_full()
                                        .bg(Palette::CARD)
                                        .child(
                                            text(move || item_sig.get().count.to_string())
                                                .text_size(px(Type::MICRO))
                                                .font_weight(FontWeight::BOLD)
                                                .tabular_nums()
                                                .text_color(Palette::BLOCKED),
                                        ),
                                )
                        },
                    )))
            },
        )
    };

    let log_stream_section = move |c: AppController| {
        let e_ctrl = c.clone();
        let r_ctrl = c.clone();
        let l_ctrl = c.clone();
        let reset_c = reset_filter_ctrl.clone();
        let act_c = empty_action_ctrl.clone();
        view()
            .gap(px(Space::SECTION))
            .child(when(
                move || e_ctrl.filtered_logs().is_empty(),
                move || {
                    let (op, ty) = reveal_on_mount(5.0, 180.0);
                    let reset_ctrl = reset_c.clone();
                    let act_ctrl = act_c.clone();
                    card()
                        .items_center()
                        .gap_3()
                        .py_5()
                        .bind_opacity(&op)
                        .bind_translate_y(&ty)
                        .child(when(
                            move || has_logs.get().is_empty(),
                            move || empty_state_emblem(ICON_PULSE, accent),
                        ))
                        .child(when(
                            move || !has_logs.get().is_empty(),
                            move || empty_state_muted_tile(ICON_SEARCH),
                        ))
                        .child(
                            text(move || {
                                let lang = language.get().resolve();
                                if has_logs.get().is_empty() {
                                    lang.activity_empty()
                                } else {
                                    lang.activity_empty_filtered()
                                }
                            })
                            .max_w(px(460.0))
                            .text_size(px(Type::BODY))
                            .line_height(px(Leading::BODY))
                            .text_center()
                            .text_pretty()
                            .text_color(Palette::TEXT_MUTED),
                        )
                        .child(when(
                            move || has_logs.get().is_empty(),
                            move || {
                                let label_ctrl = act_ctrl.clone();
                                let c = act_ctrl.clone();
                                action_button(
                                    move || {
                                        let lang = language.get().resolve();
                                        SharedString::from(
                                            if label_ctrl.is_rule_filtering_active() {
                                                lang.btn_inspect_domain()
                                            } else {
                                                lang.hero_toggle_action(false)
                                            },
                                        )
                                    },
                                    "Orient From Empty Activity",
                                    true,
                                    accent,
                                    move || {
                                        if c.is_rule_filtering_active_untracked() {
                                            c.open_rule_inspector();
                                        } else {
                                            c.toggle_protection();
                                        }
                                    },
                                )
                            },
                        ))
                        .child(when(
                            move || !has_logs.get().is_empty(),
                            move || {
                                let rc = reset_ctrl.clone();
                                action_button(
                                    move || {
                                        SharedString::from(
                                            language.get().resolve().btn_clear_filters(),
                                        )
                                    },
                                    "Reset Query Log Filters",
                                    false,
                                    accent,
                                    move || {
                                        rc.log_search.set(String::new());
                                        rc.log_filter.set(LogFilter::All);
                                    },
                                )
                            },
                        ))
                },
            ))
            .child(when(
                move || !r_ctrl.filtered_logs().is_empty(),
                move || {
                    let list_ctrl = l_ctrl.clone();
                    let row_ctrl = l_ctrl.clone();
                    card().gap_2().child(each(
                        move || list_ctrl.filtered_logs(),
                        |entry: &QueryLogEntry| entry.id,
                        move |entry_sig, idx_sig| {
                            query_log_row(row_ctrl.clone(), entry_sig, idx_sig)
                        },
                    ))
                },
            ))
    };

    let b_paused = paused_banner;
    let b_top = top_blocked_card;
    let b_stream = log_stream_section.clone();
    let s_paused = paused_banner;
    let s_top = top_blocked_card;
    let s_stream = log_stream_section;

    view()
        .flex_1()
        .child(
            view()
                .w_full()
                .items_center()
                .px(move || px(gutter_px()))
                .pt(move || {
                    if is_compact_height() {
                        px(8.0)
                    } else if is_wide_layout() {
                        px(16.0)
                    } else {
                        px(12.0)
                    }
                })
                .pb(move || {
                    if is_compact_height() {
                        px(4.0)
                    } else {
                        px(8.0)
                    }
                })
                .child(
                    view()
                        .w_full()
                        .max_w(px(PAGE_MAX_WIDTH))
                        .rounded(px(Radius::TILE))
                        .border_curve(BorderCurve::Continuous)
                        .bg(Palette::CARD)
                        .border_1()
                        .border_color(Palette::CARD_RING)
                        .border_t_color(Palette::CARD_TOP_EDGE)
                        .style_with(|s| s.shadow(card_shadows(dark())))
                        .px_4()
                        .py_3()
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
                                            text(move || {
                                                language.get().resolve().dns_query_log_title()
                                            })
                                            .truncate()
                                            .text_size(px(Type::CARD_TITLE))
                                            .line_height(px(Leading::TITLE))
                                            .letter_spacing(px(Tracking::HEADING))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(Palette::TEXT_PRIMARY),
                                        )
                                        .child(when(
                                            move || !has_logs.get().is_empty(),
                                            move || {
                                                badge(
                                                    move || {
                                                        SharedString::from(
                                                            has_logs.get().len().to_string(),
                                                        )
                                                    },
                                                    Palette::TEXT_SECONDARY,
                                                    Palette::TONE,
                                                )
                                            },
                                        ))
                                        .child(when(
                                            move || is_desktop && har_enabled.get(),
                                            move || {
                                                badge(
                                                    move || {
                                                        SharedString::from(
                                                            language
                                                                .get()
                                                                .resolve()
                                                                .har_active_badge(),
                                                        )
                                                    },
                                                    Palette::AMBER,
                                                    Palette::AMBER_SOFT,
                                                )
                                            },
                                        )),
                                ),
                        )
                        .child(when(
                            move || is_wide_layout() && !is_compact_height(),
                            move || log_filter_controls(wide_controls_ctrl.clone()),
                        )),
                ),
        )
        .child(
            scroll().flex_1().child(page_scroll_body(
                PAGE_MAX_WIDTH,
                view()
                    .gap(px(Space::SECTION))
                    .child(when(
                        move || !is_wide_layout() || is_compact_height(),
                        move || log_filter_controls(compact_controls_ctrl.clone()),
                    ))
                    .child(when(
                        move || !has_logs.get().is_empty(),
                        move || log_summary_strip(has_logs, language),
                    ))
                    .child(when(
                        move || !is_bento_layout(),
                        move || {
                            view()
                                .gap(px(Space::SECTION))
                                .child(s_paused(enable_logging_ctrl.clone()))
                                .child(s_top(rows_ctrl.clone()))
                                .child(s_stream(has_rows_ctrl.clone()))
                        },
                    ))
                    .child(when(is_bento_layout, move || {
                        let ins = inspector_ctrl.clone();
                        view()
                            .flex_row()
                            .items_start()
                            .gap(px(Space::SECTION))
                            .child(
                                view()
                                    .flex_1()
                                    .min_w(px(0.0))
                                    .child(b_stream(stream_ctrl.clone())),
                            )
                            .child(when(inspector_needed, move || {
                                view()
                                    .w(px(300.0))
                                    .flex_shrink_0()
                                    .gap(px(Space::SECTION))
                                    .child(b_paused(ins.clone()))
                                    .child(b_top(ins.clone()))
                            }))
                    })),
            )),
        )
}

fn log_summary_strip(
    logs: Signal<Vec<QueryLogEntry>>,
    language: Signal<crate::i18n::AppLanguage>,
) -> impl IntoElement {
    let blocked_ratio = animated_ratio(move || {
        logs.with(|items| {
            if items.is_empty() {
                return 0.0;
            }
            let blocked = items.iter().filter(|e| e.outcome.is_blocked()).count();
            blocked as f32 / items.len() as f32
        })
    });

    card()
        .gap_2()
        .py_3()
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    view()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(badge(
                            move || {
                                let lang = language.get().resolve();
                                SharedString::from(format!(
                                    "{} {}",
                                    lang.log_filter_label(LogFilter::All),
                                    logs.with(Vec::len)
                                ))
                            },
                            Palette::TEXT_SECONDARY,
                            Palette::TONE,
                        ))
                        .child(badge(
                            move || {
                                let lang = language.get().resolve();
                                let n = logs.with(|items| {
                                    items.iter().filter(|e| e.outcome.is_blocked()).count()
                                });
                                SharedString::from(format!(
                                    "{} {n}",
                                    lang.log_filter_label(LogFilter::Blocked)
                                ))
                            },
                            Palette::BLOCKED,
                            Palette::BLOCKED_SOFT,
                        ))
                        .child(badge(
                            move || {
                                let lang = language.get().resolve();
                                let n = logs.with(|items| {
                                    items.iter().filter(|e| !e.outcome.is_blocked()).count()
                                });
                                SharedString::from(format!(
                                    "{} {n}",
                                    lang.log_filter_label(LogFilter::Allowed)
                                ))
                            },
                            Palette::ALLOWED,
                            Palette::ALLOWED_SOFT,
                        )),
                ),
        )
        .child(
            view()
                .h(px(5.0))
                .w_full()
                .rounded_full()
                .bg(Palette::ALLOWED_SOFT)
                .overflow_hidden()
                .flex_row()
                .child(
                    view()
                        .h_full()
                        .w_full()
                        .rounded_full()
                        .origin_left()
                        .bg(Palette::BLOCKED)
                        .bind_transform(TransformKind::ScaleX, &blocked_ratio),
                ),
        )
}

fn outcome_icon_tile(
    outcome: QueryOutcome,
    status_fg: AdaptiveColor,
    status_bg: AdaptiveColor,
    size: f32,
) -> View {
    let icon_svg = match outcome {
        QueryOutcome::Blocked => ICON_SHIELD,
        QueryOutcome::CnameBlocked => ICON_BRANCH,
        QueryOutcome::Allowed => ICON_CHECK,
        QueryOutcome::Error => ICON_CLOSE,
    };
    view()
        .w(px(size))
        .h(px(size))
        .rounded(px(Radius::MICRO))
        .border_curve(BorderCurve::Continuous)
        .flex_shrink_0()
        .bg(status_bg)
        .items_center()
        .justify_center()
        .child(glyph(icon_svg, size * 0.52, status_fg))
}

fn query_log_row(
    ctrl: AppController,
    entry_sig: ReadSignal<QueryLogEntry>,
    idx_sig: ReadSignal<usize>,
) -> impl IntoElement {
    let initial = entry_sig.get_untracked();
    let domain = initial.domain;
    let is_blocked = initial.outcome.is_blocked();
    let accent = ctrl.accent;
    let language = ctrl.language;
    let action_ctrl = ctrl.clone();

    let (status_fg, status_bg) = match initial.outcome {
        QueryOutcome::Blocked => (Palette::BLOCKED, Palette::BLOCKED_SOFT),
        QueryOutcome::CnameBlocked => (Palette::AMBER, Palette::AMBER_SOFT),
        QueryOutcome::Allowed => (Palette::ALLOWED, Palette::ALLOWED_SOFT),
        QueryOutcome::Error => (Palette::SHIELD_PAUSED, Palette::SHIELD_PAUSED_SOFT),
    };

    let detail_text = move || {
        let e = entry_sig.get();
        let cache_tag = if e.cached {
            language.get().resolve().cached_suffix()
        } else {
            ""
        };
        format_query_log_detail(&e, cache_tag)
    };

    let status_chip = move || {
        badge(
            move || {
                SharedString::from(
                    language
                        .get()
                        .resolve()
                        .outcome_badge(entry_sig.get().outcome),
                )
            },
            status_fg,
            status_bg,
        )
    };

    let toggle_btn = move || {
        let act = action_ctrl.clone();
        let dom = domain.clone();
        semantic_pill_button(
            move || {
                let lang = language.get().resolve();
                SharedString::from(if is_blocked {
                    lang.btn_allow()
                } else {
                    lang.btn_block()
                })
            },
            if is_blocked {
                format!("Allow {domain}")
            } else {
                format!("Block {domain}")
            },
            move || {
                if is_blocked {
                    SemanticTone::Allow
                } else {
                    SemanticTone::Block
                }
            },
            accent,
            move || {
                if is_blocked {
                    act.quick_allow_domain(&dom);
                } else {
                    act.quick_block_domain(&dom);
                }
            },
        )
    };

    let wide_toggle = toggle_btn.clone();
    let compact_toggle = toggle_btn;
    let wide_detail = detail_text;
    let compact_detail = detail_text;

    view()
        .gap_2()
        .child(when(move || idx_sig.get() > 0, divider))
        .child(
            view()
                .px_2()
                .py_1()
                .rounded(px(Radius::ROW))
                .border_curve(BorderCurve::Continuous)
                .transition_colors()
                .duration(DURATION_FEEDBACK_MS)
                .hover(|s| s.bg(Palette::CARD_HOVER))
                .child(when(is_wide_layout, move || {
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(outcome_icon_tile(
                            initial.outcome,
                            status_fg,
                            status_bg,
                            28.0,
                        ))
                        .child(
                            view()
                                .flex_1()
                                .min_w(px(0.0))
                                .gap_1()
                                .child(
                                    text(move || entry_sig.get().domain)
                                        .truncate()
                                        .text_size(px(Type::BODY))
                                        .line_height(px(Leading::BODY))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(Palette::TEXT_PRIMARY),
                                )
                                .child(
                                    text(wide_detail)
                                        .truncate()
                                        .text_size(px(Type::CAPTION))
                                        .line_height(px(Leading::CAPTION))
                                        .tabular_nums()
                                        .text_color(Palette::TEXT_MUTED),
                                ),
                        )
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .flex_shrink_0()
                                .child(status_chip())
                                .child(wide_toggle()),
                        )
                }))
                .child(when(
                    move || !is_wide_layout(),
                    move || {
                        view()
                            .gap_2()
                            .child(
                                view()
                                    .flex_row()
                                    .flex_wrap()
                                    .items_center()
                                    .justify_between()
                                    .gap_2()
                                    .child(outcome_icon_tile(
                                        initial.outcome,
                                        status_fg,
                                        status_bg,
                                        24.0,
                                    ))
                                    .child(
                                        view().flex_1().min_w(px(120.0)).child(
                                            text(move || entry_sig.get().domain)
                                                .truncate()
                                                .text_size(px(Type::BODY))
                                                .line_height(px(Leading::BODY))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(Palette::TEXT_PRIMARY),
                                        ),
                                    )
                                    .child(status_chip()),
                            )
                            .child(
                                view()
                                    .flex_row()
                                    .style_when(
                                        move || is_ultra_narrow() || is_large_text(),
                                        |s| s.flex_wrap(),
                                    )
                                    .items_center()
                                    .justify_between()
                                    .gap_2()
                                    .child(
                                        view().flex_1().min_w(px(120.0)).child(
                                            text(compact_detail)
                                                .truncate()
                                                .text_size(px(Type::CAPTION))
                                                .line_height(px(Leading::CAPTION))
                                                .tabular_nums()
                                                .text_color(Palette::TEXT_MUTED),
                                        ),
                                    )
                                    .child(compact_toggle()),
                            )
                    },
                )),
        )
}
