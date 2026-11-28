//! Activity tab: live searchable in-memory DNS query stream with pill filter tabs,
//! top blocked summary chips, leading monogram badges, and one-tap Allow / Block actions.

use adshield_dns::{DomainHitCount, QueryLogEntry, QueryOutcome};
use nsh_core::prelude::*;

use crate::{
    state::{AppController, LogFilter},
    ui::{
        icons::ICON_PULSE,
        motion::reveal_on_mount,
        theme::{
            PAGE_MAX_WIDTH, Palette, SegmentPos, Space, action_button, badge, card, card_header,
            connected_segment, is_wide_layout, page_scroll_body, text_input, tone_tile,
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
    let empty_ctrl = ctrl.clone();
    let reset_filter_ctrl = ctrl.clone();
    let has_logs = ctrl.logs;
    let is_desktop = ctrl.platform.is_desktop;
    let har_enabled = ctrl.har_recording_enabled;

    view()
        .flex_1()
        .child(
            view()
                .w_full()
                .items_center()
                .px(move || if is_wide_layout() { px(24.0) } else { px(16.0) })
                .pt_1()
                .pb_2()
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
                                            .text_size(px(15.0))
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
                        .child(when(is_wide_layout, move || {
                            log_filter_controls(wide_controls_ctrl.clone())
                        })),
                ),
        )
        .child(
            scroll().flex_1().child(page_scroll_body(
                PAGE_MAX_WIDTH,
                view()
                    .gap(px(Space::SECTION))
                    .child(when(
                        move || !is_wide_layout(),
                        move || log_filter_controls(compact_controls_ctrl.clone()),
                    ))
                    .child(when(
                        move || !logging_enabled.get(),
                        move || {
                            let enable_ctrl = enable_logging_ctrl.clone();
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
                                            .text_size(px(13.0))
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
                                            .text_size(px(12.0))
                                            .text_color(Palette::TEXT_SECONDARY),
                                        ),
                                )
                                .child(action_button(
                                    move || {
                                        SharedString::from(
                                            language.get().resolve().btn_enable_logging(),
                                        )
                                    },
                                    "Enable Activity Logging",
                                    true,
                                    accent,
                                    move || enable_ctrl.toggle_query_logging(),
                                ))
                        },
                    ))
                    .child(when(
                        move || !top_blocked.get().is_empty(),
                        move || {
                            let (op, ty) = reveal_on_mount(5.0, 180.0);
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
                                    |item_sig, _| {
                                        view().max_w(px(220.0)).child(badge(
                                            move || {
                                                let item = item_sig.get();
                                                SharedString::from(format!(
                                                    "{} ({})",
                                                    item.domain, item.count
                                                ))
                                            },
                                            Palette::BLOCKED,
                                            Palette::BLOCKED_SOFT,
                                        ))
                                    },
                                )))
                        },
                    ))
                    .child(when(
                        move || empty_ctrl.filtered_logs().is_empty(),
                        move || {
                            let (op, ty) = reveal_on_mount(5.0, 180.0);
                            let reset_ctrl = reset_filter_ctrl.clone();
                            card()
                                .items_center()
                                .gap_3()
                                .py_6()
                                .bind_opacity(&op)
                                .bind_translate_y(&ty)
                                .child(
                                    text(move || {
                                        let lang = language.get().resolve();
                                        if has_logs.get().is_empty() {
                                            lang.activity_empty()
                                        } else {
                                            lang.activity_empty_filtered()
                                        }
                                    })
                                    .text_size(px(13.0))
                                    .text_color(Palette::TEXT_MUTED),
                                )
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
                        move || !has_rows_ctrl.filtered_logs().is_empty(),
                        move || {
                            let list_ctrl = rows_ctrl.clone();
                            let row_ctrl = ctrl.clone();
                            card().gap_2().child(each(
                                move || list_ctrl.filtered_logs(),
                                |entry: &QueryLogEntry| entry.id,
                                move |entry_sig, _| query_log_row(row_ctrl.clone(), entry_sig),
                            ))
                        },
                    )),
            )),
        )
}

fn monogram_tile(
    glyph_char: &'static str,
    size: f32,
    status_fg: AdaptiveColor,
    status_bg: AdaptiveColor,
) -> View {
    view()
        .w(px(size))
        .h(px(size))
        .rounded(px(10.0))
        .border_curve(BorderCurve::Continuous)
        .bg(status_bg)
        .flex_shrink_0()
        .items_center()
        .justify_center()
        .child(
            text(glyph_char)
                .text_size(px(12.0))
                .font_weight(FontWeight::BOLD)
                .text_color(status_fg),
        )
}

fn query_log_row(ctrl: AppController, entry_sig: ReadSignal<QueryLogEntry>) -> impl IntoElement {
    let initial = entry_sig.get_untracked();
    let domain = initial.domain;
    let is_blocked = initial.outcome.is_blocked();
    let accent = ctrl.accent;
    let language = ctrl.language;
    let action_ctrl = ctrl.clone();

    let (glyph_char, status_fg, status_bg) = match initial.outcome {
        QueryOutcome::Blocked => ("B", Palette::BLOCKED, Palette::BLOCKED_SOFT),
        QueryOutcome::CnameBlocked => ("C", Palette::AMBER, Palette::AMBER_SOFT),
        QueryOutcome::Allowed => ("A", Palette::ALLOWED, Palette::ALLOWED_SOFT),
        QueryOutcome::Error => ("!", Palette::SHIELD_PAUSED, Palette::SHIELD_PAUSED_SOFT),
    };

    let detail_text = move || {
        let e = entry_sig.get();
        let detail = if let Some(cname) = e.cname_target {
            format!("CNAME → {cname}")
        } else if let Some(rule) = e.matched_rule {
            rule
        } else {
            e.upstream_label
        };
        let cache_tag = if e.cached {
            language.get().resolve().cached_suffix()
        } else {
            ""
        };
        format!(
            "{} · {detail} · {} µs{cache_tag}",
            e.record_type, e.latency_us
        )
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

    tone_tile()
        .gap_2()
        .child(when(is_wide_layout, move || {
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_3()
                .child(monogram_tile(glyph_char, 32.0, status_fg, status_bg))
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .gap_1()
                        .child(
                            text(move || entry_sig.get().domain)
                                .truncate()
                                .text_size(px(13.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(Palette::TEXT_PRIMARY),
                        )
                        .child(
                            text(wide_detail)
                                .truncate()
                                .text_size(px(11.0))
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
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(monogram_tile(glyph_char, 30.0, status_fg, status_bg))
                            .child(
                                view().flex_1().min_w(px(0.0)).child(
                                    text(move || entry_sig.get().domain)
                                        .truncate()
                                        .text_size(px(14.0))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(Palette::TEXT_PRIMARY),
                                ),
                            )
                            .child(status_chip()),
                    )
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                view().flex_1().min_w(px(0.0)).child(
                                    text(compact_detail)
                                        .truncate()
                                        .text_size(px(11.0))
                                        .tabular_nums()
                                        .text_color(Palette::TEXT_MUTED),
                                ),
                            )
                            .child(compact_toggle()),
                    )
            },
        ))
}
