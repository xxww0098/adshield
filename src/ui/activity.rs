//! Activity tab: live searchable in-memory DNS query stream with pill filter tabs,
//! top blocked summary chips, leading monogram badges, and one-tap Allow / Block actions.

use nsh_base::button;
use nsh_core::prelude::*;

use crate::{
    state::{
        AppController, AppTab, DomainHitCount, LogFilter, QueryLogEntry, QueryOutcome,
        format_query_log_detail,
    },
    ui::{
        icons::{ICON_PULSE, ICON_SEARCH},
        motion::{DURATION_FEEDBACK_MS, reveal_on_mount},
        theme::{
            Leading, PAGE_MAX_WIDTH, PROSE_MAX_WIDTH, Palette, Radius, SegmentPos, Space, Tracking,
            Type, action_button, badge, card, card_header, connected_segment, divider,
            empty_state_emblem, empty_state_muted_tile, gutter_px, is_bento_layout,
            is_compact_height, is_large_text, is_ultra_narrow, is_wide_layout, page_scroll_body,
            text_input,
        },
    },
};

fn log_filter_controls(ctrl: AppController) -> impl IntoElement {
    let filter_ctrl = ctrl.clone();
    let log_filter = ctrl.log_filter;
    let accent = ctrl.accent;
    let language = ctrl.language;

    view()
        .style_when(is_wide_layout, |s| s.flex_row().items_center().gap_3())
        .style_when(move || !is_wide_layout(), |s| s.gap_2())
        .child(text_input(
            ctrl.log_search,
            move || language.get().resolve().log_search_placeholder().to_owned(),
            "Search Query Log",
            |_: &str| {},
        ))
        .child(
            view()
                .flex_row()
                .gap_1()
                .style_when(is_wide_layout, |s| s.w(px(300.0)).flex_shrink_0())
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
                                SharedString::from(language.get().resolve().log_filter_label(kind))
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
}

/// Renders the live in-memory DNS query Activity screen.
pub fn activity_screen(ctrl: AppController) -> impl IntoElement {
    let clear_ctrl = ctrl.clone();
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
    let enabled = ctrl.protection_enabled;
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
                    .bind_opacity(&op)
                    .bind_translate_y(&ty)
                    .child(
                        view()
                            .flex_1()
                            .min_w(px(180.0))
                            .gap_1()
                            .child(
                                text(move || {
                                    language
                                        .get()
                                        .resolve()
                                        .activity_logging_paused_title()
                                })
                                .text_size(px(Type::BODY))
                                .line_height(px(Leading::BODY))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(Palette::AMBER),
                            )
                            .child(
                                text(move || {
                                    language
                                        .get()
                                        .resolve()
                                        .activity_logging_paused_desc()
                                })
                                .max_w(px(PROSE_MAX_WIDTH))
                                .text_size(px(Type::LABEL))
                                .line_height(px(Leading::LABEL))
                                .text_pretty()
                                .text_color(Palette::TEXT_SECONDARY),
                            ),
                    )
                    .child(action_button(
                        move || {
                            SharedString::from(language.get().resolve().btn_enable_logging())
                        },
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
                    .child(card_header(ICON_PULSE, move || {
                        SharedString::from(language.get().resolve().top_blocked_title())
                    }))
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
                                .accessibility_label(Some(
                                    format!("Filter by {label_dom}").into(),
                                ))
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
                                .max_w(px(220.0))
                                .px_2()
                                .py_1()
                                .items_center()
                                .justify_center()
                                .rounded(px(Radius::MICRO))
                                .border_curve(BorderCurve::Continuous)
                                .bg(Palette::BLOCKED_SOFT)
                                .border_1()
                                .border_color(move || {
                                    if search_sig.get() == sel_dom {
                                        Palette::BLOCKED
                                    } else {
                                        AdaptiveColor::TRANSPARENT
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
                                    text(move || {
                                        let item = item_sig.get();
                                        format!("{} ({})", item.domain, item.count)
                                    })
                                    .truncate()
                                    .text_size(px(Type::CAPTION))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .tabular_nums()
                                    .text_color(Palette::BLOCKED),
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
                        .py_6()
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
                                let c = act_ctrl.clone();
                                action_button(
                                    move || {
                                        let lang = language.get().resolve();
                                        SharedString::from(if enabled.get() {
                                            lang.btn_inspect_domain()
                                        } else {
                                            lang.hero_toggle_action(false)
                                        })
                                    },
                                    "Orient From Empty Activity",
                                    true,
                                    accent,
                                    move || {
                                        if c.protection_enabled.get_untracked() {
                                            c.show_diagnostics.set(true);
                                            c.active_tab.set(AppTab::Protection);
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
                .pt_1()
                .pb(move || if is_compact_height() { px(4.0) } else { px(8.0) })
                .child(
                    view()
                        .w_full()
                        .max_w(px(PAGE_MAX_WIDTH))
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
                                )
                                .child(action_button(
                                    move || {
                                        SharedString::from(language.get().resolve().btn_clear_log())
                                    },
                                    "Clear Query Log",
                                    false,
                                    accent,
                                    move || clear_ctrl.request_clear_query_log(),
                                )),
                        )
                        .child(when(
                            move || is_wide_layout() && !is_compact_height(),
                            move || log_filter_controls(wide_controls_ctrl.clone()),
                        ))
                        .child(divider()),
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

fn status_dot(status_fg: AdaptiveColor) -> View {
    view()
        .w(px(8.0))
        .h(px(8.0))
        .rounded_full()
        .flex_shrink_0()
        .bg(status_fg)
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
        action_button(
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
            false,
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
                .py_1()
                .child(when(is_wide_layout, move || {
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(status_dot(status_fg))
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
                                    .child(status_dot(status_fg))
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
