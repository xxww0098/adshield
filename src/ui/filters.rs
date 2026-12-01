//! Filters tab for HTTPS subscriptions, local rule file imports, and custom rules.

use nsh_base::{tab, tabs};
use nsh_core::{geometry::Axis, prelude::*};

use crate::{
    state::{
        AppController, CustomRuleKind, CustomRuleMode, FilterSubTab, SubscriptionRow,
        classify_custom_rule,
    },
    ui::{
        icons::{
            ICON_CHECK, ICON_CHEVRON_LEFT, ICON_CHEVRON_RIGHT, ICON_GLOBE, ICON_IMPORT,
            ICON_REFRESH, ICON_RULE_LIST, ICON_SHIELD, ICON_SLIDERS, NAV_FILTERS, glyph,
        },
        motion::{
            DURATION_FEEDBACK_MS, DURATION_STATE_MS, directional_tab_motion, reveal_on_mount,
        },
        theme::{
            ActionTone, FONT_MONO, Leading, PAGE_MAX_WIDTH, Palette, Radius, SegmentPos, Space,
            Tracking, Type, action_button, adaptive_action_button,
            adaptive_icon_action_button_busy, badge, card, card_error_banner, card_header_accent,
            connected_segment, control_shadows, divider, empty_state_muted_tile, format_count,
            inline_field_error, input_action_row, is_bento_layout, is_compact_height,
            is_wide_layout, modal_shell, page_scroll_body, primary_button_shadows,
            quiet_danger_button, surface_icon_action_button, text_input, toggle_switch,
            tonal_icon_action_button, tone_tile,
        },
    },
};

/// Renders subscriptions and custom rules.
pub fn filters_screen(ctrl: AppController) -> impl IntoElement {
    let subtab = ctrl.filter_subtab;
    let list_ctrl = ctrl.clone();
    let custom_ctrl = ctrl.clone();
    let (panel_op, panel_tx) = directional_tab_motion(subtab, FilterSubTab::index, 16.0);
    let scroll_ref = element_ref();
    let prev_subtab = std::cell::Cell::new(subtab.get_untracked());
    effect(move || {
        let next = subtab.get();
        if prev_subtab.replace(next) != next {
            scroll_ref.scroll_to(point(px(0.0), px(0.0)), false);
        }
    });

    view().flex_1().child(subtab_bar(ctrl)).child(
        scroll()
            .flex_1()
            .element_ref(&scroll_ref)
            .child(page_scroll_body(
                PAGE_MAX_WIDTH,
                view()
                    .gap(px(Space::SECTION))
                    .overflow_hidden()
                    .bind_opacity(&panel_op)
                    .bind_translate_x(&panel_tx)
                    .child(when(
                        move || subtab.get() == FilterSubTab::Subscriptions,
                        move || subscriptions_panel(list_ctrl.clone()),
                    ))
                    .child(when(
                        move || subtab.get() == FilterSubTab::CustomRules,
                        move || custom_rules_panel(custom_ctrl.clone()),
                    )),
            )),
    )
}

fn subtab_bar(ctrl: AppController) -> impl IntoElement {
    let active = ctrl.filter_subtab;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let items = [
        (FilterSubTab::Subscriptions, "Lists"),
        (FilterSubTab::CustomRules, "Custom Rules"),
    ];

    view()
        .w_full()
        .items_center()
        .px(move || if is_wide_layout() { px(24.0) } else { px(16.0) })
        .pt(move || {
            if is_compact_height() {
                px(8.0)
            } else if is_wide_layout() {
                px(16.0)
            } else {
                px(12.0)
            }
        })
        .pb_2()
        .child(
            view()
                .w_full()
                .max_w(px(PAGE_MAX_WIDTH))
                .items_center()
                .child(
                    tabs()
                        .w_full()
                        .style_when(is_wide_layout, |s| s.max_w(px(520.0)))
                        .orientation(Some(Axis::Horizontal))
                        .accessibility_label(Some("Filter Sections".into()))
                        .indicator_style(move |s| {
                            s.top_1().bottom_1().rounded_full().style_with(move |st| {
                                let tok = accent.get().tokens();
                                st.bg(tok.primary)
                                    .bg_linear_to_b()
                                    .gradient_from(tok.primary)
                                    .gradient_to(tok.primary_deep)
                                    .shadow(primary_button_shadows(accent.get(), dark()))
                            })
                        })
                        .relative()
                        .flex_row()
                        .p_1()
                        .rounded_full()
                        .bg(Palette::CARD)
                        .border_1()
                        .border_color(Palette::CARD_RING)
                        .border_t_color(Palette::CARD_TOP_EDGE)
                        .style_with(|s| s.shadow(control_shadows(dark())))
                        .gap_1()
                        .children(items.into_iter().map(move |(kind, a11y)| {
                            tab()
                                .selected(move || active.get() == kind)
                                .accessibility_label(Some(a11y.into()))
                                .on_press(move || {
                                    active.set(kind);
                                    haptic(Haptic::Selection);
                                })
                                .cursor_pointer()
                                .flex_1()
                                .min_w(px(0.0))
                                .min_h(px(40.0))
                                .px_2()
                                .py_2()
                                .rounded_full()
                                .items_center()
                                .justify_center()
                                .bg(AdaptiveColor::TRANSPARENT)
                                .transition()
                                .duration(DURATION_FEEDBACK_MS)
                                .ease_bezier(0.16, 1.0, 0.3, 1.0)
                                .hover(move |s| {
                                    s.bg(move || {
                                        if active.get() == kind {
                                            AdaptiveColor::TRANSPARENT
                                        } else {
                                            Palette::CARD_HOVER
                                        }
                                    })
                                })
                                .active(|s| s.scale(0.95).opacity(0.84))
                                .focus_visible(move |s| {
                                    s.ring(px(2.0))
                                        .ring_color(move || accent.get().tokens().primary)
                                })
                                .child(
                                    text(move || language.get().resolve().filter_subtab(kind))
                                        .truncate()
                                        .text_size(px(Type::LABEL))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(move || {
                                            if active.get() == kind {
                                                accent.get().tokens().on_primary
                                            } else {
                                                Palette::TEXT_SECONDARY
                                            }
                                        })
                                        .transition_colors()
                                        .duration(DURATION_FEEDBACK_MS),
                                )
                        })),
                ),
        )
}

fn rule_list_pages<T: Clone + 'static>(
    ctrl: AppController,
    items: Signal<Vec<T>>,
) -> (impl Fn() -> Vec<T> + Copy, impl IntoElement) {
    let page_size = if ctrl.platform.is_android {
        6
    } else {
        usize::MAX
    };
    let page = signal(0usize);
    let last_page = move || items.with(Vec::len).saturating_sub(1) / page_size;
    effect(move || {
        let last = last_page();
        if page.get_untracked() > last {
            page.set(last);
        }
    });
    let visible = move || {
        let index = page.get();
        items.with(|rows| {
            rows.chunks(page_size)
                .nth(index)
                .unwrap_or_default()
                .to_vec()
        })
    };
    let language = ctrl.language;
    let accent = ctrl.accent;
    let pager = when(
        move || last_page() > 0,
        move || {
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .px_2()
                .py_1()
                .rounded(px(Radius::TILE))
                .border_curve(BorderCurve::Continuous)
                .bg(Palette::TONE)
                .border_1()
                .border_color(Palette::TONE_BORDER)
                .child(view().flex_1().items_start().child(when(
                    move || page.get() > 0,
                    move || {
                        surface_icon_action_button(
                            ICON_CHEVRON_LEFT,
                            move || language.get().resolve().btn_previous_page(),
                            "Previous Page",
                            accent,
                            move || page.update(|n| *n = n.saturating_sub(1)),
                        )
                    },
                )))
                .child(
                    view()
                        .px_3()
                        .py_1()
                        .rounded_full()
                        .bg(Palette::CARD)
                        .border_1()
                        .border_color(Palette::CARD_RING)
                        .child(
                            text(move || format!("{} / {}", page.get() + 1, last_page() + 1))
                                .text_size(px(Type::LABEL))
                                .font_weight(FontWeight::SEMIBOLD)
                                .tabular_nums()
                                .text_color(Palette::TEXT_PRIMARY),
                        ),
                )
                .child(view().flex_1().items_end().child(when(
                    move || page.get() < last_page(),
                    move || {
                        surface_icon_action_button(
                            ICON_CHEVRON_RIGHT,
                            move || language.get().resolve().btn_next_page(),
                            "Next Page",
                            accent,
                            move || page.set((page.get_untracked() + 1).min(last_page())),
                        )
                    },
                )))
        },
    );
    (visible, pager)
}

/// Modal hosting the "Add Filter List URL" form: URL, optional display name, inline validation
/// error, and the Add & Sync action. Mounted from the root `modal_overlay`.
pub fn add_list_modal(ctrl: AppController) -> impl IntoElement {
    let show = ctrl.show_add_list_modal;
    let sub_err = ctrl.sub_input_error;
    let sub_url = ctrl.new_sub_url;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let cancel_ctrl = ctrl.clone();
    let submit_ctrl = ctrl.clone();
    let submit_url_ctrl = ctrl.clone();
    let submit_name_ctrl = ctrl;

    when(
        move || show.get(),
        move || {
            // The render callback is an Fn, so every handler needs its own controller clone.
            let cancel = cancel_ctrl.clone();
            let url_changed = submit_url_ctrl.clone();
            let name_changed = submit_name_ctrl.clone();
            let submit = submit_ctrl.clone();

            let body = view()
                .gap_3()
                .child(
                    view()
                        .gap_1()
                        .child(field_label(move || {
                            SharedString::from(language.get().resolve().sub_url_label())
                        }))
                        .child(text_input(
                            url_changed.new_sub_url,
                            "https://example.com/filter-list.txt".to_owned(),
                            "Subscription URL Input",
                            move |_: &str| {
                                let _added = url_changed.add_custom_subscription();
                            },
                        )),
                )
                .child(
                    view()
                        .gap_1()
                        .child(field_label(move || {
                            SharedString::from(language.get().resolve().sub_name_label())
                        }))
                        .child(text_input(
                            name_changed.new_sub_name,
                            move || language.get().resolve().sub_name_placeholder().to_owned(),
                            "Subscription Name Input",
                            move |_: &str| {
                                let _added = name_changed.add_custom_subscription();
                            },
                        )),
                )
                .child(inline_field_error(sub_err));

            let footer = view()
                .flex_row()
                .items_center()
                .justify_end()
                .flex_wrap()
                .gap_2()
                .pt_1()
                .child(action_button(
                    move || SharedString::from(language.get().resolve().btn_cancel()),
                    "Cancel Add Filter List",
                    false,
                    accent,
                    move || cancel.cancel_add_list_modal(),
                ))
                .child(adaptive_action_button(
                    move || SharedString::from(language.get().resolve().btn_add_list()),
                    "Add Custom Subscription",
                    move || {
                        if sub_url.get().trim().is_empty() {
                            ActionTone::Tonal
                        } else {
                            ActionTone::Primary
                        }
                    },
                    accent,
                    move || {
                        let _added = submit.add_custom_subscription();
                    },
                ));

            modal_shell(
                "add-filter-list-modal",
                50,
                440.0,
                Some(560.0),
                ICON_RULE_LIST,
                move || accent.get().tokens().primary,
                move || accent.get().tokens().soft,
                move || SharedString::from(language.get().resolve().add_remote_sub_title()),
                body,
                footer,
            )
        },
    )
}

/// Small uppercase-style field label rendered above a modal input.
fn field_label(copy: impl IntoReactive<SharedString>) -> impl IntoElement {
    text(copy)
        .text_size(px(Type::CAPTION))
        .line_height(px(Leading::CAPTION))
        .font_weight(FontWeight::MEDIUM)
        .text_color(Palette::TEXT_MUTED)
}

fn subscriptions_panel(ctrl: AppController) -> impl IntoElement {
    let refresh_ctrl = ctrl.clone();
    let import_ctrl = ctrl.clone();
    let open_add_ctrl = ctrl.clone();
    let empty_import_ctrl = ctrl.clone();
    let empty_custom_ctrl = ctrl.clone();
    let catalog_ctrl = ctrl.clone();
    let subs = ctrl.subscriptions;
    let engine_stats = ctrl.engine_stats;
    let refreshing = ctrl.refreshing_lists;
    let accent = ctrl.accent;
    let language = ctrl.language;

    view()
        .gap(px(Space::SECTION))
        .child(
            card()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_3()
                .child(
                    view()
                        .flex_1()
                        .min_w(px(180.0))
                        .flex_row()
                        .items_center()
                        .gap_3()
                        .child(
                            view()
                                .w(px(38.0))
                                .h(px(38.0))
                                .rounded(px(Radius::ROW))
                                .border_curve(BorderCurve::Continuous)
                                .flex_shrink_0()
                                .bg(move || accent.get().tokens().soft)
                                .border_1()
                                .border_color(move || accent.get().tokens().soft_border)
                                .items_center()
                                .justify_center()
                                .child(glyph(ICON_SHIELD, 18.0, move || {
                                    accent.get().tokens().primary
                                })),
                        )
                        .child(
                            view()
                                .flex_1()
                                .min_w(px(0.0))
                                .gap_1()
                                .child(
                                    text(move || {
                                        let (enabled, total) = subs.with(|rows| {
                                            (rows.iter().filter(|r| r.enabled).count(), rows.len())
                                        });
                                        language.get().resolve().fmt_lists_active(enabled, total)
                                    })
                                    .text_size(px(Type::CARD_TITLE))
                                    .line_height(px(Leading::TITLE))
                                    .letter_spacing(px(Tracking::HEADING))
                                    .font_weight(FontWeight::BOLD)
                                    .tabular_nums()
                                    .text_color(Palette::TEXT_PRIMARY),
                                )
                                .child(
                                    text(move || {
                                        let dns_rules = engine_stats.get().total_dns_rules();
                                        let total = format_count(dns_rules);
                                        language
                                            .get()
                                            .resolve()
                                            .fmt_lists_ready_subtitle(&total, dns_rules > 0)
                                    })
                                    .text_size(px(Type::LABEL))
                                    .line_height(px(Leading::LABEL))
                                    .tabular_nums()
                                    .text_color(Palette::TEXT_MUTED),
                                ),
                        ),
                )
                .child(adaptive_icon_action_button_busy(
                    ICON_REFRESH,
                    move || {
                        SharedString::from(
                            language.get().resolve().btn_refresh_lists(refreshing.get()),
                        )
                    },
                    "Refresh Filter Lists",
                    move || {
                        if subs.with(Vec::is_empty) {
                            ActionTone::Tonal
                        } else {
                            ActionTone::Primary
                        }
                    },
                    move || refreshing.get(),
                    accent,
                    move || refresh_ctrl.refresh_subscriptions(),
                )),
        )
        // Primary BYOL entry card. The add-URL form itself is a modal (opened on demand) so the
        // list view stays scannable; one-tap local file import stays inline here.
        .child(
            card()
                .test_id("add-filter-source-card")
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_3()
                .child(
                    view()
                        .flex_1()
                        .min_w(px(180.0))
                        .gap_1()
                        .child(card_header_accent(
                            NAV_FILTERS,
                            move || {
                                SharedString::from(language.get().resolve().add_remote_sub_title())
                            },
                            accent,
                        ))
                        .child(
                            text(move || language.get().resolve().add_list_hint())
                                .text_size(px(Type::CAPTION))
                                .line_height(px(Leading::CAPTION))
                                .text_pretty()
                                .text_color(Palette::TEXT_MUTED),
                        ),
                )
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .flex_wrap()
                        .justify_end()
                        // When the row wraps on a narrow card the group lands alone on the second
                        // line; an auto inline-start margin spends that line's free space here, so
                        // the buttons stay flush with the card's trailing edge (and wide layouts,
                        // where the text block already grows, are unchanged).
                        .ml(Length::Auto)
                        .gap_2()
                        .child(tonal_icon_action_button(
                            ICON_IMPORT,
                            move || SharedString::from(language.get().resolve().btn_import_file()),
                            "Import Local Rule File",
                            accent,
                            move || import_ctrl.import_local_rule_file(),
                        ))
                        .child(action_button(
                            move || {
                                SharedString::from(language.get().resolve().btn_open_add_list())
                            },
                            "Add Filter List",
                            true,
                            accent,
                            move || open_add_ctrl.open_add_list_modal(),
                        )),
                ),
        )
        .child({
            let retry_sub = ctrl.clone();
            let dis_sub = ctrl.clone();
            card_error_banner(
                ctrl.subscriptions_error,
                move || SharedString::from(language.get().resolve().btn_retry()),
                move || retry_sub.refresh_subscriptions(),
                move || dis_sub.subscriptions_error.set(None),
                accent,
            )
        })
        .child(when(
            move || subs.with(Vec::is_empty),
            move || {
                let imp = empty_import_ctrl.clone();
                let custom = empty_custom_ctrl.clone();
                let (op, ty) = reveal_on_mount(6.0, 180.0);
                card()
                    .test_id("filters-empty-state")
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .flex_wrap()
                    .gap_3()
                    .py_3()
                    .bind_opacity(&op)
                    .bind_translate_y(&ty)
                    .child(
                        view()
                            .flex_1()
                            .min_w(px(160.0))
                            .flex_row()
                            .items_center()
                            .gap_3()
                            .child(
                                view()
                                    .w(px(36.0))
                                    .h(px(36.0))
                                    .rounded(px(Radius::CHIP))
                                    .border_curve(BorderCurve::Continuous)
                                    .flex_shrink_0()
                                    .bg(move || accent.get().tokens().soft)
                                    .border_1()
                                    .border_color(move || accent.get().tokens().soft_border)
                                    .items_center()
                                    .justify_center()
                                    .child(glyph(NAV_FILTERS, 17.0, move || {
                                        accent.get().tokens().primary
                                    })),
                            )
                            .child(
                                view().flex_1().min_w(px(0.0)).child(
                                    text(move || language.get().resolve().filters_empty_title())
                                        .text_size(px(Type::SUBHEAD))
                                        .line_height(px(Leading::SUBHEAD))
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
                            .justify_end()
                            // Same wrapped-line rule as the add-source card: keep the actions flush
                            // with the trailing edge once they drop below the copy.
                            .ml(Length::Auto)
                            .gap_2()
                            .child(action_button(
                                move || {
                                    SharedString::from(language.get().resolve().btn_import_file())
                                },
                                "Empty State Import Local File",
                                false,
                                accent,
                                move || imp.import_local_rule_file(),
                            ))
                            .child(action_button(
                                move || {
                                    SharedString::from(
                                        language.get().resolve().btn_write_custom_rules(),
                                    )
                                },
                                "Open Custom Rules Tab",
                                false,
                                accent,
                                move || custom.filter_subtab.set(FilterSubTab::CustomRules),
                            )),
                    )
            },
        ))
        .child(when(
            move || !subs.with(Vec::is_empty),
            move || {
                let (visible, pager) = rule_list_pages(ctrl.clone(), subs);
                let single_ctrl = ctrl.clone();
                let bento_ctrl = ctrl.clone();
                card()
                    .gap_3()
                    .child(pager)
                    .child(when(
                        move || !is_bento_layout(),
                        move || {
                            let row_ctrl = single_ctrl.clone();
                            view().gap_1().child(each(
                                visible,
                                |row: &SubscriptionRow| row.id.clone(),
                                move |row_sig, idx_sig| {
                                    let initial = row_sig.get_untracked();
                                    view()
                                        .gap_2()
                                        .child(when(move || idx_sig.get() > 0, divider))
                                        .child(subscription_row(
                                            row_ctrl.clone(),
                                            move || row_sig.get(),
                                            initial.id,
                                            initial.name,
                                            initial.is_custom,
                                        ))
                                },
                            ))
                        },
                    ))
                    .child(when(is_bento_layout, move || {
                        let row_ctrl = bento_ctrl.clone();
                        view().gap_3().child(each(
                            move || {
                                visible()
                                    .chunks(2)
                                    .map(|c| (c[0].clone(), c.get(1).cloned()))
                                    .collect::<Vec<_>>()
                            },
                            |(a, b)| {
                                format!("{}:{}", a.id, b.as_ref().map_or("", |r| r.id.as_str()))
                            },
                            move |pair_sig, _| {
                                let (first, second) = pair_sig.get_untracked();
                                let left = subscription_tile(
                                    row_ctrl.clone(),
                                    move || pair_sig.get().0,
                                    first.id,
                                    first.name,
                                    first.is_custom,
                                )
                                .flex_1()
                                .min_w(px(0.0));
                                let right = if let Some(sec) = second {
                                    subscription_tile(
                                        row_ctrl.clone(),
                                        move || {
                                            pair_sig.get().1.unwrap_or_else(|| pair_sig.get().0)
                                        },
                                        sec.id,
                                        sec.name,
                                        sec.is_custom,
                                    )
                                    .flex_1()
                                    .min_w(px(0.0))
                                } else {
                                    view().flex_1().min_w(px(0.0))
                                };
                                view()
                                    .flex_row()
                                    .items_stretch()
                                    .gap_3()
                                    .child(left)
                                    .child(right)
                            },
                        ))
                    }))
            },
        ))
        .child(recommended_catalog_card(catalog_ctrl))
}

/// Curated open-source filter catalog card (pure metadata, zero bundled rules, 1-click HTTPS opt-in).
fn recommended_catalog_entry_card(
    ctrl: AppController,
    entry: &'static crate::state::RecommendedListEntry,
    compact_tile: bool,
) -> View {
    let subs = ctrl.subscriptions;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let entry_url = entry.url;
    let entry_id = entry.id;
    let entry_name = entry.name;
    let entry_license = entry.license;
    let entry_cat = entry.category.label();
    let is_added = move || subs.with(|s| s.iter().any(|r| r.url == entry_url));

    let sub_btn = nsh_base::button()
        .accessibility_label(Some(format!("Subscribe recommended {entry_id}").into()))
        .on_press(move || ctrl.subscribe_recommended_list(entry))
        .cursor_pointer()
        .flex_shrink_0()
        .min_h(px(34.0))
        .hit_slop(EdgeInsets::all(px(6.0)))
        .px_3()
        .py(px(6.0))
        .rounded_full()
        .border_1()
        .flex_row()
        .items_center()
        .gap_1()
        .bg(move || {
            if is_added() {
                Palette::ALLOWED_SOFT
            } else {
                accent.get().tokens().soft
            }
        })
        .border_color(move || {
            if is_added() {
                Palette::ALLOWED_SOFT
            } else {
                accent.get().tokens().soft_border
            }
        })
        .transition()
        .duration(DURATION_FEEDBACK_MS)
        .ease_bezier(0.16, 1.0, 0.3, 1.0)
        .hover(|s| s.opacity(0.90))
        .active(|s| s.scale(0.95).opacity(0.84))
        .focus_visible(move |s| {
            s.ring(px(2.0))
                .ring_color(move || accent.get().tokens().primary)
                .ring_offset(px(2.0))
        })
        .child(when(is_added, move || {
            glyph(ICON_CHECK, 13.0, Palette::ALLOWED)
        }))
        .child(
            text(move || {
                let lang = language.get().resolve();
                SharedString::from(if is_added() {
                    lang.badge_subscribed()
                } else {
                    lang.btn_subscribe_now()
                })
            })
            .text_size(px(Type::LABEL))
            .line_height(px(Leading::LABEL))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(move || {
                if is_added() {
                    Palette::ALLOWED
                } else {
                    accent.get().tokens().primary
                }
            }),
        );

    let title_row = view()
        .flex_row()
        .flex_wrap()
        .items_center()
        .gap_2()
        .child(
            text(entry_name)
                .text_size(px(Type::BODY))
                .line_height(px(Leading::BODY))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(Palette::TEXT_PRIMARY),
        )
        .child(badge(
            entry_cat,
            move || accent.get().tokens().primary,
            move || accent.get().tokens().soft,
        ))
        .child(badge(entry_license, Palette::TEXT_SECONDARY, Palette::TONE));

    let summary_text = text(move || language.get().resolve().recommended_entry_summary(entry))
        .style_when(move || compact_tile, |s| s.truncate())
        .style_when(move || !compact_tile, |s| s.text_pretty())
        .text_size(px(Type::CAPTION))
        .line_height(px(Leading::CAPTION))
        .text_color(Palette::TEXT_MUTED);

    if compact_tile {
        tone_tile()
            .gap_2()
            .justify_between()
            .child(
                view()
                    .flex_row()
                    .items_start()
                    .justify_between()
                    .gap_2()
                    .child(view().flex_1().min_w(px(0.0)).gap_1().child(title_row))
                    .child(sub_btn),
            )
            .child(summary_text)
    } else {
        view()
            .flex_row()
            .items_center()
            .justify_between()
            .flex_wrap()
            .gap_2()
            .py_1()
            .child(
                view()
                    .flex_1()
                    .min_w(px(190.0))
                    .gap_1()
                    .child(title_row)
                    .child(summary_text),
            )
            .child(sub_btn)
    }
}

fn recommended_catalog_card(ctrl: AppController) -> impl IntoElement {
    let subs = ctrl.subscriptions;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let starter_ctrl = ctrl.clone();
    let catalog_expanded = signal(false);
    let is_android = ctrl.platform.is_android;
    let show_empty_catalog = move || !is_android && subs.with(Vec::is_empty);

    card()
        .test_id("recommended-catalog-card")
        .gap_3()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(card_header_accent(
                    ICON_GLOBE,
                    move || {
                        SharedString::from(language.get().resolve().recommended_catalog_title())
                    },
                    accent,
                ))
                .child(
                    view()
                        .flex_row()
                        .flex_auto()
                        .flex_wrap()
                        .items_center()
                        .justify_end()
                        .gap_2()
                        .child(adaptive_action_button(
                            move || SharedString::from(language.get().resolve().btn_starter_pack()),
                            "Subscribe Recommended Starter Pack",
                            move || {
                                if subs.with(Vec::is_empty) {
                                    ActionTone::Primary
                                } else {
                                    ActionTone::Tonal
                                }
                            },
                            accent,
                            move || starter_ctrl.subscribe_recommended_starter_pack(),
                        ))
                        .child(when(
                            move || !show_empty_catalog(),
                            move || {
                                action_button(
                                    move || {
                                        let lang = language.get().resolve();
                                        SharedString::from(
                                            lang.btn_toggle_catalog(catalog_expanded.get()),
                                        )
                                    },
                                    "Toggle Recommended Catalog",
                                    false,
                                    accent,
                                    move || catalog_expanded.update(|v| *v = !*v),
                                )
                            },
                        )),
                ),
        )
        .child(when(
            move || show_empty_catalog() || catalog_expanded.get(),
            move || {
                let mobile_ctrl = ctrl.clone();
                let bento_ctrl = ctrl.clone();
                let entries_mobile = ctrl.recommended_catalog_entries();
                let entries_bento = entries_mobile.clone();
                view()
                    .child(when(
                        move || !is_bento_layout(),
                        move || {
                            let row_ctrl = mobile_ctrl.clone();
                            view()
                                .gap_2()
                                .children(entries_mobile.iter().copied().enumerate().map(
                                    move |(idx, entry)| {
                                        view().gap_2().child(when(move || idx > 0, divider)).child(
                                            recommended_catalog_entry_card(
                                                row_ctrl.clone(),
                                                entry,
                                                false,
                                            ),
                                        )
                                    },
                                ))
                        },
                    ))
                    .child(when(is_bento_layout, move || {
                        let grid_ctrl = bento_ctrl.clone();
                        view()
                            .gap_3()
                            .children(entries_bento.chunks(2).map(move |pair| {
                                let left = recommended_catalog_entry_card(
                                    grid_ctrl.clone(),
                                    pair[0],
                                    true,
                                )
                                .flex_1()
                                .min_w(px(0.0));
                                let right = if let Some(&sec) = pair.get(1) {
                                    recommended_catalog_entry_card(grid_ctrl.clone(), sec, true)
                                        .flex_1()
                                        .min_w(px(0.0))
                                } else {
                                    view().flex_1().min_w(px(0.0))
                                };
                                view()
                                    .flex_row()
                                    .items_stretch()
                                    .gap_3()
                                    .child(left)
                                    .child(right)
                            }))
                    }))
            },
        ))
}

fn subscription_tile(
    ctrl: AppController,
    get_row: impl Fn() -> SubscriptionRow + Copy + 'static,
    row_id: String,
    row_name: String,
    is_custom: bool,
) -> View {
    let accent = ctrl.accent;
    tone_tile()
        .border_1()
        .border_color(move || {
            if get_row().enabled {
                accent.get().tokens().soft_border
            } else {
                Palette::TONE_BORDER
            }
        })
        .transition_colors()
        .duration(DURATION_STATE_MS)
        .child(subscription_row(ctrl, get_row, row_id, row_name, is_custom))
}

fn subscription_row(
    ctrl: AppController,
    get_row: impl Fn() -> SubscriptionRow + Copy + 'static,
    row_id: String,
    row_name: String,
    is_custom: bool,
) -> View {
    let accent = ctrl.accent;
    let language = ctrl.language;
    let toggle_ctrl = ctrl.clone();
    let del_ctrl = ctrl;
    let id_for_toggle = row_id.clone();
    let id_for_delete = row_id;

    view()
        .gap_2()
        .py_1()
        .justify_between()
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
                        .gap_1()
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(
                                    view().flex_1().min_w(px(0.0)).child(
                                        text(move || get_row().name)
                                            .truncate()
                                            .text_size(px(Type::SUBHEAD))
                                            .line_height(px(Leading::SUBHEAD))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(Palette::TEXT_PRIMARY),
                                    ),
                                )
                                .child(badge(
                                    move || {
                                        let row = get_row();
                                        let localized = language
                                            .get()
                                            .resolve()
                                            .category_label(&row.category_label)
                                            .to_owned();
                                        SharedString::from(localized)
                                    },
                                    move || accent.get().tokens().primary,
                                    move || accent.get().tokens().soft,
                                )),
                        )
                        .child(
                            text(move || get_row().description)
                                .text_size(px(Type::LABEL))
                                .line_height(px(Leading::LABEL))
                                .text_pretty()
                                .text_color(Palette::TEXT_MUTED),
                        ),
                )
                .child(toggle_switch(
                    move || get_row().enabled,
                    format!("Toggle {row_name}"),
                    accent,
                    move |_| toggle_ctrl.toggle_subscription(&id_for_toggle),
                )),
        )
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
                                .w(px(6.0))
                                .h(px(6.0))
                                .rounded_full()
                                .flex_shrink_0()
                                .bg(move || {
                                    let row = get_row();
                                    if row.synced_live {
                                        Palette::RUNNING_DOT
                                    } else if row.enabled {
                                        accent.get().tokens().primary
                                    } else {
                                        Palette::SHIELD_PAUSED
                                    }
                                })
                                .transition_colors()
                                .duration(DURATION_STATE_MS),
                        )
                        .child(
                            view().flex_1().min_w(px(0.0)).child(
                                text(move || {
                                    let r = get_row();
                                    let count = format_count(r.rule_count);
                                    language.get().resolve().fmt_sub_rule_count(
                                        &count,
                                        r.synced_live,
                                        r.is_local_import(),
                                        r.synced_via.as_deref(),
                                    )
                                })
                                .truncate()
                                .text_size(px(Type::CAPTION))
                                .tabular_nums()
                                .text_color(Palette::TEXT_MUTED),
                            ),
                        ),
                )
                .child(when(is_custom, move || {
                    let del = del_ctrl.clone();
                    let id = id_for_delete.clone();
                    quiet_danger_button(
                        move || SharedString::from(language.get().resolve().btn_remove()),
                        format!("Remove subscription {id}"),
                        accent,
                        move || del.remove_custom_subscription(&id),
                    )
                })),
        )
}

fn custom_rules_panel(ctrl: AppController) -> impl IntoElement {
    let mode = ctrl.custom_rule_mode;
    let rules = ctrl.user_rules;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let add_ctrl = ctrl.clone();
    let submit_ctrl = ctrl.clone();

    let composer = card()
        .gap_3()
        .child(card_header_accent(
            ICON_SLIDERS,
            move || SharedString::from(language.get().resolve().add_custom_rule_title()),
            accent,
        ))
        .child(
            view()
                .flex_row()
                .gap_1()
                .style_when(is_wide_layout, |s| s.max_w(px(340.0)))
                .child(connected_segment(
                    None,
                    move || SharedString::from(language.get().resolve().custom_mode_block()),
                    "Custom rule mode Block",
                    SegmentPos::First,
                    move || mode.get() == CustomRuleMode::Block,
                    accent,
                    move || mode.set(CustomRuleMode::Block),
                ))
                .child(connected_segment(
                    None,
                    move || SharedString::from(language.get().resolve().custom_mode_allow()),
                    "Custom rule mode Allow (Whitelist)",
                    SegmentPos::Last,
                    move || mode.get() == CustomRuleMode::Allow,
                    accent,
                    move || mode.set(CustomRuleMode::Allow),
                )),
        )
        .child(input_action_row(
            text_input(
                ctrl.custom_rule_input,
                move || {
                    language
                        .get()
                        .resolve()
                        .custom_rule_placeholder()
                        .to_owned()
                },
                "Custom Rule Input",
                move |_: &str| submit_ctrl.add_custom_rule_from_input(),
            ),
            action_button(
                move || SharedString::from(language.get().resolve().btn_add_rule()),
                "Add Custom Rule",
                true,
                accent,
                move || add_ctrl.add_custom_rule_from_input(),
            ),
        ))
        .child(inline_field_error(ctrl.custom_rule_input_error));

    let list_section = view()
        .gap(px(Space::SECTION))
        .child(when(
            move || rules.with(Vec::is_empty),
            move || {
                let (op, ty) = reveal_on_mount(5.0, 180.0);
                card()
                    .items_center()
                    .gap_3()
                    .py_4()
                    .bind_opacity(&op)
                    .bind_translate_y(&ty)
                    .child(empty_state_muted_tile(ICON_SLIDERS))
                    .child(
                        text(move || language.get().resolve().custom_rules_empty())
                            .max_w(px(460.0))
                            .text_size(px(Type::BODY))
                            .line_height(px(Leading::BODY))
                            .text_center()
                            .text_pretty()
                            .text_color(Palette::TEXT_MUTED),
                    )
            },
        ))
        .child(when(
            move || !rules.with(Vec::is_empty),
            move || {
                let (visible, pager) = rule_list_pages(ctrl.clone(), rules);
                let row_ctrl = ctrl.clone();
                card()
                    .gap_2()
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(card_header_accent(
                                ICON_SLIDERS,
                                move || {
                                    SharedString::from(
                                        language
                                            .get()
                                            .resolve()
                                            .filter_subtab(FilterSubTab::CustomRules),
                                    )
                                },
                                accent,
                            ))
                            .child(badge(
                                move || SharedString::from(rules.with(Vec::len).to_string()),
                                Palette::TEXT_SECONDARY,
                                Palette::TONE,
                            )),
                    )
                    .child(pager)
                    .child(each(
                        visible,
                        |r: &String| r.clone(),
                        move |rule_sig, idx_sig| {
                            let del_ctrl = row_ctrl.clone();
                            let raw_rule = rule_sig.get_untracked();
                            let kind = classify_custom_rule(&raw_rule);
                            let (badge_fg, badge_bg) = match kind {
                                CustomRuleKind::Cosmetic => (Palette::AMBER, Palette::AMBER_SOFT),
                                CustomRuleKind::Allow => (Palette::ALLOWED, Palette::ALLOWED_SOFT),
                                CustomRuleKind::Block => (Palette::BLOCKED, Palette::BLOCKED_SOFT),
                            };

                            view()
                                .gap_2()
                                .child(when(move || idx_sig.get() > 0, divider))
                                .child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .justify_between()
                                        .gap_2()
                                        .py_1()
                                        .child(
                                            view()
                                                .flex_1()
                                                .min_w(px(0.0))
                                                .flex_row()
                                                .items_center()
                                                .gap_2()
                                                .child(badge(
                                                    move || {
                                                        let lang = language.get().resolve();
                                                        SharedString::from(match kind {
                                                            CustomRuleKind::Cosmetic => {
                                                                lang.rule_badge_cosmetic()
                                                            }
                                                            CustomRuleKind::Allow => {
                                                                lang.rule_badge_allow()
                                                            }
                                                            CustomRuleKind::Block => {
                                                                lang.rule_badge_block()
                                                            }
                                                        })
                                                    },
                                                    badge_fg,
                                                    badge_bg,
                                                ))
                                                .child(
                                                    view()
                                                        .flex_1()
                                                        .min_w(px(0.0))
                                                        .px_2()
                                                        .py_1()
                                                        .rounded(px(Radius::MICRO))
                                                        .border_curve(BorderCurve::Continuous)
                                                        .bg(Palette::TONE)
                                                        .border_1()
                                                        .border_color(Palette::TONE_BORDER)
                                                        .child(
                                                            text(move || rule_sig.get())
                                                                .truncate()
                                                                .font_family(FONT_MONO)
                                                                .text_size(px(Type::LABEL))
                                                                .line_height(px(Leading::LABEL))
                                                                .text_color(Palette::TEXT_PRIMARY),
                                                        ),
                                                ),
                                        )
                                        .child(quiet_danger_button(
                                            move || {
                                                SharedString::from(
                                                    language.get().resolve().btn_remove(),
                                                )
                                            },
                                            format!("Remove rule {raw_rule}"),
                                            accent,
                                            move || del_ctrl.remove_user_rule(&raw_rule),
                                        )),
                                )
                        },
                    ))
            },
        ));

    view()
        .style_when(is_bento_layout, |s| s.flex_row().items_start())
        .gap(px(Space::SECTION))
        .child(
            view()
                .style_when(is_bento_layout, |s| s.w(px(360.0)).flex_shrink_0())
                .child(composer),
        )
        .child(view().flex_1().min_w(px(0.0)).child(list_section))
}
