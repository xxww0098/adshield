//! Filters tab: user-provided HTTPS filter source URLs, local rule file imports,
//! custom user rules, and Safari Content Blocker JSON / Apple `.mobileconfig` DNS exporters.

use nsh_base::{button, tab, tabs};
use nsh_core::{geometry::Axis, prelude::*};

use crate::{
    state::{AppController, CustomRuleMode, ExportFormat, FilterSubTab, SubscriptionRow},
    ui::{
        icons::{ICON_COPY, ICON_GLOBE, ICON_REFRESH, ICON_SLIDERS, NAV_FILTERS, glyph},
        motion::{
            DURATION_FEEDBACK_MS, DURATION_STATE_MS, directional_tab_motion, reveal_on_mount,
            sync_spin_animation,
        },
        theme::{
            PAGE_MAX_WIDTH, Palette, SegmentPos, Space, action_button, badge, card,
            card_error_banner, card_header, connected_segment, disclosure_button, format_count,
            icon_action_button, inline_field_error, is_bento_layout, is_wide_layout,
            page_scroll_body, text_input, toggle_switch, tone_tile,
        },
    },
};

/// Renders the Filters management tab (Lists, Custom Rules, Export).
pub fn filters_screen(ctrl: AppController) -> impl IntoElement {
    let subtab = ctrl.filter_subtab;
    let list_ctrl = ctrl.clone();
    let custom_ctrl = ctrl.clone();
    let export_ctrl = ctrl.clone();
    let (panel_op, panel_tx) = directional_tab_motion(subtab, FilterSubTab::index, 16.0);

    view().flex_1().child(subtab_bar(ctrl)).child(
        scroll().flex_1().child(page_scroll_body(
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
                ))
                .child(when(
                    move || subtab.get() == FilterSubTab::Export,
                    move || export_panel(export_ctrl.clone()),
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
        (FilterSubTab::Export, "Export"),
    ];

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
                .items_center()
                .child(
                    tabs()
                        .w_full()
                        .style_when(is_wide_layout, |s| s.max_w(px(520.0)))
                        .orientation(Some(Axis::Horizontal))
                        .accessibility_label(Some("Filter Sections".into()))
                        // Native spring-gliding accent capsule across Lists / Custom Rules / Export.
                        .indicator_style(move |s| {
                            s.top_1()
                                .bottom_1()
                                .rounded_full()
                                .bg(move || accent.get().tokens().primary)
                                .shadow_xs()
                        })
                        .relative()
                        .flex_row()
                        .p_1()
                        .rounded_full()
                        .bg(Palette::CARD)
                        .border_1()
                        .border_color(Palette::CARD_RING)
                        .shadow_xs()
                        .gap_1()
                        .children(items.into_iter().map(move |(kind, a11y)| {
                            let select = ctrl.filter_subtab;
                            tab()
                                .selected(move || active.get() == kind)
                                .accessibility_label(Some(a11y.into()))
                                .on_press(move || {
                                    select.set(kind);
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
                                        .text_size(px(12.0))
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

fn subscriptions_panel(ctrl: AppController) -> impl IntoElement {
    let refresh_ctrl = ctrl.clone();
    let import_ctrl = ctrl.clone();
    let empty_import_ctrl = ctrl.clone();
    let empty_custom_ctrl = ctrl.clone();
    let add_ctrl = ctrl.clone();
    let add_submit_name_ctrl = ctrl.clone();
    let add_submit_url_ctrl = ctrl.clone();
    let catalog_ctrl = ctrl.clone();
    let subs = ctrl.subscriptions;
    let sub_err = ctrl.sub_input_error;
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
                        .min_w(px(0.0))
                        .gap_1()
                        .child(
                            text(move || {
                                let enabled = subs.get().iter().filter(|r| r.enabled).count();
                                let total = subs.get().len();
                                language.get().resolve().fmt_lists_active(enabled, total)
                            })
                            .text_size(px(15.0))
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
                            .text_size(px(12.0))
                            .tabular_nums()
                            .text_color(Palette::TEXT_MUTED),
                        ),
                )
                .child(
                    button()
                        .busy(move || refreshing.get())
                        .accessibility_label(Some("Refresh Filter Lists".into()))
                        .on_press(move || refresh_ctrl.refresh_subscriptions())
                        .cursor_pointer()
                        .flex_shrink_0()
                        .min_h(px(36.0))
                        .hit_slop(EdgeInsets::all(px(4.0)))
                        .flex_row()
                        .gap_1()
                        .px_3()
                        .py_2()
                        .rounded_full()
                        .bg(move || accent.get().tokens().primary)
                        .border_1()
                        .border_color(AdaptiveColor::TRANSPARENT)
                        .items_center()
                        .justify_center()
                        .transition()
                        .duration(DURATION_FEEDBACK_MS)
                        .ease_bezier(0.16, 1.0, 0.3, 1.0)
                        .hover(|s| s.opacity(0.92))
                        .active(|s| s.scale(0.97).opacity(0.82))
                        .focus_visible(move |s| {
                            s.ring(px(2.0))
                                .ring_color(move || accent.get().tokens().primary)
                                .ring_offset(px(2.0))
                        })
                        .child(
                            glyph(ICON_REFRESH, 14.0, move || accent.get().tokens().on_primary)
                                .style_when(
                                    move || refreshing.get(),
                                    |s| s.animation(sync_spin_animation()),
                                ),
                        )
                        .child(
                            text(move || {
                                SharedString::from(
                                    language.get().resolve().btn_refresh_lists(refreshing.get()),
                                )
                            })
                            .text_size(px(12.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(move || accent.get().tokens().on_primary),
                        ),
                ),
        )
        // Primary BYOL card: Add Filter Source URL (`https://...`) immediately visible up front.
        .child(
            card()
                .test_id("add-filter-source-card")
                .gap_3()
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .flex_wrap()
                        .gap_2()
                        .child(card_header(NAV_FILTERS, move || {
                            SharedString::from(language.get().resolve().add_remote_sub_title())
                        }))
                        .child(action_button(
                            move || SharedString::from(language.get().resolve().btn_import_file()),
                            "Import Local Rule File",
                            false,
                            accent,
                            move || import_ctrl.import_local_rule_file(),
                        )),
                )
                .child(
                    view()
                        .gap_1()
                        .child(
                            text(move || language.get().resolve().sub_url_label())
                                .text_size(px(11.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(Palette::TEXT_SECONDARY),
                        )
                        .child(text_input(
                            add_ctrl.new_sub_url,
                            "https://example.com/filter-list.txt".to_owned(),
                            "Subscription URL Input",
                            move |_: &str| add_submit_url_ctrl.add_custom_subscription(),
                        )),
                )
                .child(
                    view()
                        .gap_1()
                        .child(
                            text(move || language.get().resolve().sub_name_label())
                                .text_size(px(11.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(Palette::TEXT_SECONDARY),
                        )
                        .child(text_input(
                            add_ctrl.new_sub_name,
                            move || language.get().resolve().sub_name_placeholder().to_owned(),
                            "Subscription Name Input",
                            move |_: &str| add_submit_name_ctrl.add_custom_subscription(),
                        )),
                )
                .child(inline_field_error(sub_err))
                .child(view().flex_row().flex_wrap().gap_2().child(action_button(
                    move || SharedString::from(language.get().resolve().btn_add_list()),
                    "Add Custom Subscription",
                    true,
                    accent,
                    move || add_ctrl.add_custom_subscription(),
                ))),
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
            move || subs.get().is_empty(),
            move || {
                let imp = empty_import_ctrl.clone();
                let custom = empty_custom_ctrl.clone();
                let (op, ty) = reveal_on_mount(6.0, 180.0);
                card()
                    .test_id("filters-empty-state")
                    .items_center()
                    .gap_3()
                    .py_5()
                    .bind_opacity(&op)
                    .bind_translate_y(&ty)
                    .child(
                        view()
                            .w(px(40.0))
                            .h(px(40.0))
                            .rounded(px(14.0))
                            .border_curve(BorderCurve::Continuous)
                            .bg(move || accent.get().tokens().soft)
                            .items_center()
                            .justify_center()
                            .child(glyph(NAV_FILTERS, 20.0, move || {
                                accent.get().tokens().primary
                            })),
                    )
                    .child(
                        view()
                            .items_center()
                            .gap_1()
                            .max_w(px(460.0))
                            .child(
                                text(move || language.get().resolve().filters_empty_title())
                                    .text_size(px(15.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(Palette::TEXT_PRIMARY),
                            )
                            .child(
                                text(move || language.get().resolve().filters_empty_desc())
                                    .text_size(px(12.0))
                                    .text_color(Palette::TEXT_MUTED),
                            ),
                    )
                    .child(
                        view()
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .justify_center()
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
            move || !subs.get().is_empty(),
            move || {
                let single_ctrl = ctrl.clone();
                let bento_ctrl = ctrl.clone();
                card()
                    .gap_3()
                    .child(when(
                        move || !is_bento_layout(),
                        move || {
                            let row_ctrl = single_ctrl.clone();
                            view().gap_2().child(each(
                                subs,
                                |row: &SubscriptionRow| row.id.clone(),
                                move |row_sig, _| {
                                    let initial = row_sig.get_untracked();
                                    subscription_tile(
                                        row_ctrl.clone(),
                                        move || row_sig.get(),
                                        initial.id,
                                        initial.name,
                                        initial.is_custom,
                                    )
                                },
                            ))
                        },
                    ))
                    .child(when(is_bento_layout, move || {
                        let row_ctrl = bento_ctrl.clone();
                        view().gap_3().child(each(
                            move || {
                                subs.get()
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
fn recommended_catalog_card(ctrl: AppController) -> impl IntoElement {
    let subs = ctrl.subscriptions;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let is_desktop = ctrl.platform.is_desktop;
    let starter_ctrl = ctrl.clone();

    let entries: Vec<&'static adshield_filter::RecommendedListEntry> =
        adshield_filter::RECOMMENDED_LIST_CATALOG
            .iter()
            .filter(|entry| {
                is_desktop
                    || entry.scope == adshield_filter::RecommendedPlatformScope::AllPlatforms
            })
            .collect();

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
                .child(card_header(ICON_GLOBE, move || {
                    SharedString::from(language.get().resolve().recommended_catalog_title())
                }))
                .child(action_button(
                    move || SharedString::from(language.get().resolve().btn_starter_pack()),
                    "Subscribe Recommended Starter Pack",
                    true,
                    accent,
                    move || starter_ctrl.subscribe_recommended_starter_pack(),
                )),
        )
        .child(
            text(move || language.get().resolve().recommended_catalog_desc())
                .text_size(px(12.0))
                .text_color(Palette::TEXT_MUTED),
        )
        .child(view().gap_2().children(entries.into_iter().map(move |entry| {
            let add_ctrl = ctrl.clone();
            let entry_url = entry.url;
            let entry_id = entry.id;
            let entry_name = entry.name;
            let entry_license = entry.license;
            let entry_cat = entry.category.label();
            let is_added = move || subs.get().iter().any(|r| r.url == entry_url);

            tone_tile()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(
                    view()
                        .flex_1()
                        .min_w(px(190.0))
                        .gap_1()
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .flex_wrap()
                                .gap_1()
                                .child(
                                    text(entry_name)
                                        .text_size(px(13.0))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(Palette::TEXT_PRIMARY),
                                )
                                .child(badge(entry_cat, Palette::TEXT_SECONDARY, Palette::SURFACE_ALT))
                                .child(badge(
                                    entry_license,
                                    Palette::TEXT_MUTED,
                                    Palette::SURFACE_ALT,
                                )),
                        )
                        .child(
                            text(move || {
                                language.get().resolve().recommended_entry_summary(entry)
                            })
                            .text_size(px(11.0))
                            .text_color(Palette::TEXT_MUTED),
                        ),
                )
                .child(action_button(
                    move || {
                        let lang = language.get().resolve();
                        SharedString::from(if is_added() {
                            lang.badge_subscribed()
                        } else {
                            lang.btn_subscribe_now()
                        })
                    },
                    format!("Subscribe recommended {entry_id}"),
                    false,
                    accent,
                    move || add_ctrl.subscribe_recommended_list(entry),
                ))
        })))
}

fn subscription_tile(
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

    tone_tile()
        .gap_2()
        .justify_between()
        .border_1()
        .border_color(move || {
            if get_row().enabled {
                Palette::BORDER
            } else {
                AdaptiveColor::TRANSPARENT
            }
        })
        .transition_colors()
        .duration(DURATION_STATE_MS)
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
                                        text(move || {
                                            let row = get_row();
                                            language
                                                .get()
                                                .resolve()
                                                .preset_title(&row.id, &row.name)
                                                .to_owned()
                                        })
                                        .truncate()
                                        .text_size(px(14.0))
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
                            text(move || {
                                let row = get_row();
                                language
                                    .get()
                                    .resolve()
                                    .preset_description(&row.id, &row.description)
                                    .to_owned()
                            })
                            .text_size(px(12.0))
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
                                    let is_local = r.url.starts_with("local://");
                                    language.get().resolve().fmt_sub_rule_count(
                                        &count,
                                        r.synced_live,
                                        is_local,
                                        r.synced_via.as_deref(),
                                    )
                                })
                                .truncate()
                                .text_size(px(11.0))
                                .tabular_nums()
                                .text_color(Palette::TEXT_MUTED),
                            ),
                        ),
                )
                .child(when(is_custom, move || {
                    let del = del_ctrl.clone();
                    let id = id_for_delete.clone();
                    action_button(
                        move || SharedString::from(language.get().resolve().btn_remove()),
                        format!("Remove subscription {id}"),
                        false,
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

    view()
        .gap(px(Space::SECTION))
        .child(
            card()
                .gap_3()
                .child(card_header(ICON_SLIDERS, move || {
                    SharedString::from(language.get().resolve().add_custom_rule_title())
                }))
                .child(
                    view()
                        .flex_row()
                        .gap_1()
                        .style_when(is_wide_layout, |s| s.max_w(px(340.0)))
                        .child(connected_segment(
                            None,
                            move || {
                                SharedString::from(language.get().resolve().custom_mode_block())
                            },
                            "Custom rule mode Block",
                            SegmentPos::First,
                            move || mode.get() == CustomRuleMode::Block,
                            accent,
                            move || mode.set(CustomRuleMode::Block),
                        ))
                        .child(connected_segment(
                            None,
                            move || {
                                SharedString::from(language.get().resolve().custom_mode_allow())
                            },
                            "Custom rule mode Allow (Whitelist)",
                            SegmentPos::Last,
                            move || mode.get() == CustomRuleMode::Allow,
                            accent,
                            move || mode.set(CustomRuleMode::Allow),
                        )),
                )
                .child(
                    view()
                        .flex_row()
                        .gap_2()
                        .items_center()
                        .child(text_input(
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
                        ))
                        .child(action_button(
                            move || SharedString::from(language.get().resolve().btn_add_rule()),
                            "Add Custom Rule",
                            true,
                            accent,
                            move || add_ctrl.add_custom_rule_from_input(),
                        )),
                )
                .child(inline_field_error(ctrl.custom_rule_input_error))
                .child(
                    text(move || language.get().resolve().custom_rule_syntax_hint())
                        .text_size(px(11.0))
                        .text_color(Palette::TEXT_MUTED),
                ),
        )
        .child(when(
            move || rules.get().is_empty(),
            move || {
                let (op, ty) = reveal_on_mount(5.0, 180.0);
                card()
                    .items_center()
                    .py_6()
                    .bind_opacity(&op)
                    .bind_translate_y(&ty)
                    .child(
                        text(move || language.get().resolve().custom_rules_empty())
                            .text_size(px(13.0))
                            .text_color(Palette::TEXT_MUTED),
                    )
            },
        ))
        .child(when(
            move || !rules.get().is_empty(),
            move || {
                let row_ctrl = ctrl.clone();
                card()
                    .gap_2()
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(card_header(ICON_SLIDERS, move || {
                                SharedString::from(
                                    language
                                        .get()
                                        .resolve()
                                        .filter_subtab(FilterSubTab::CustomRules),
                                )
                            }))
                            .child(badge(
                                move || SharedString::from(rules.get().len().to_string()),
                                Palette::TEXT_SECONDARY,
                                Palette::TONE,
                            )),
                    )
                    .child(each(
                        rules,
                        |r: &String| r.clone(),
                        move |rule_sig, _| {
                            let del_ctrl = row_ctrl.clone();
                            let raw_rule = rule_sig.get_untracked();
                            let upper = raw_rule.to_ascii_uppercase();
                            let is_cosmetic = raw_rule.contains("##") || raw_rule.contains("#@#");
                            let is_allow = !is_cosmetic
                                && (raw_rule.starts_with("@@")
                                    || upper.ends_with(",DIRECT")
                                    || upper.ends_with(",ALLOW"));
                            let (badge_fg, badge_bg) = if is_cosmetic {
                                (Palette::AMBER, Palette::AMBER_SOFT)
                            } else if is_allow {
                                (Palette::ALLOWED, Palette::ALLOWED_SOFT)
                            } else {
                                (Palette::BLOCKED, Palette::BLOCKED_SOFT)
                            };

                            tone_tile()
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
                                        .child(badge(
                                            move || {
                                                let lang = language.get().resolve();
                                                SharedString::from(if is_cosmetic {
                                                    lang.rule_badge_cosmetic()
                                                } else if is_allow {
                                                    lang.rule_badge_allow()
                                                } else {
                                                    lang.rule_badge_block()
                                                })
                                            },
                                            badge_fg,
                                            badge_bg,
                                        ))
                                        .child(
                                            view().flex_1().min_w(px(0.0)).child(
                                                text(move || rule_sig.get())
                                                    .truncate()
                                                    .text_size(px(13.0))
                                                    .text_color(Palette::TEXT_PRIMARY),
                                            ),
                                        ),
                                )
                                .child(action_button(
                                    move || {
                                        SharedString::from(language.get().resolve().btn_remove())
                                    },
                                    format!("Remove rule {raw_rule}"),
                                    false,
                                    accent,
                                    move || del_ctrl.remove_user_rule(&raw_rule),
                                ))
                        },
                    ))
            },
        ))
}

fn export_panel(ctrl: AppController) -> impl IntoElement {
    // Lazily materialize export text only when the Export panel is actually mounted.
    ctrl.ensure_export_ready();
    let format = ctrl.export_format;
    let content = ctrl.export_content;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let copy_ctrl = ctrl.clone();
    let share_ctrl = ctrl.clone();
    let save_ctrl = ctrl.clone();
    let fb_copy = ctrl.clone();
    let dis_exp = ctrl.clone();
    let export_err = ctrl.export_error;
    let show_preview = ctrl.show_export_preview;
    let is_desktop = ctrl.platform.is_desktop;

    let formats = [
        (ExportFormat::SafariJson, SegmentPos::First),
        (ExportFormat::IosMobileConfig, SegmentPos::Last),
    ];

    view()
        .gap(px(Space::SECTION))
        .child(
            card()
                .gap_3()
                .child(
                    view()
                        .gap_1()
                        .child(card_header(ICON_GLOBE, move || {
                            SharedString::from(language.get().resolve().export_header())
                        }))
                        .child(
                            text(move || language.get().resolve().export_desc())
                                .text_size(px(11.0))
                                .text_color(Palette::TEXT_MUTED),
                        ),
                )
                .child(
                    view()
                        .flex_row()
                        .gap_1()
                        .style_when(is_wide_layout, |s| s.max_w(px(420.0)))
                        .children(formats.into_iter().map(move |(kind, pos)| {
                            let select_ctrl = ctrl.clone();
                            connected_segment(
                                None,
                                move || {
                                    SharedString::from(
                                        language.get().resolve().export_format_label(kind),
                                    )
                                },
                                kind.label(),
                                pos,
                                move || format.get() == kind,
                                accent,
                                move || select_ctrl.select_export_format(kind),
                            )
                        })),
                )
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .flex_wrap()
                        .gap_2()
                        .child(
                            view().flex_1().min_w(px(0.0)).child(
                                text(move || {
                                    let text_val = content.get();
                                    let lines = text_val.lines().count();
                                    language
                                        .get()
                                        .resolve()
                                        .fmt_export_size(lines, text_val.len())
                                })
                                .text_size(px(12.0))
                                .tabular_nums()
                                .text_color(Palette::TEXT_MUTED),
                            ),
                        )
                        .child(
                            view()
                                .flex_row()
                                .flex_wrap()
                                .gap_2()
                                .child(action_button(
                                    move || {
                                        SharedString::from(language.get().resolve().btn_share())
                                    },
                                    "Share Exported Rules",
                                    false,
                                    accent,
                                    move || share_ctrl.share_export(),
                                ))
                                .child(when(is_desktop, move || {
                                    let sc = save_ctrl.clone();
                                    action_button(
                                        move || {
                                            SharedString::from(
                                                language.get().resolve().btn_save_file(),
                                            )
                                        },
                                        "Save Exported Rules to File",
                                        false,
                                        accent,
                                        move || sc.save_export_to_file(),
                                    )
                                }))
                                .child(icon_action_button(
                                    ICON_COPY,
                                    move || {
                                        SharedString::from(
                                            language.get().resolve().btn_copy_export(),
                                        )
                                    },
                                    "Copy Exported Rules",
                                    true,
                                    accent,
                                    move || copy_ctrl.copy_export_to_clipboard(),
                                )),
                        ),
                )
                .child(card_error_banner(
                    export_err,
                    move || SharedString::from(language.get().resolve().btn_copy_rules_fallback()),
                    move || fb_copy.copy_export_to_clipboard(),
                    move || dis_exp.export_error.set(None),
                    accent,
                )),
        )
        .child(
            view()
                .gap(px(Space::ITEM))
                .child(disclosure_button(
                    ICON_GLOBE,
                    move || {
                        SharedString::from(language.get().resolve().export_preview_toggle_title())
                    },
                    move || {
                        SharedString::from(
                            language.get().resolve().export_preview_toggle_subtitle(),
                        )
                    },
                    || None,
                    "Toggle Export Preview",
                    show_preview,
                    accent,
                ))
                .child(when(
                    move || show_preview.get(),
                    move || {
                        let (op, ty) = reveal_on_mount(8.0, 200.0);
                        card()
                            .gap_2()
                            .bind_opacity(&op)
                            .bind_translate_y(&ty)
                            .child(
                                text(move || language.get().resolve().generated_preview_title())
                                    .text_size(px(13.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(Palette::TEXT_PRIMARY),
                            )
                            .child(
                                tone_tile().bg(Palette::SURFACE_ALT).child(
                                    scroll().max_h(px(320.0)).child(
                                        view().min_w(px(0.0)).child(
                                            text(move || {
                                                let full = content.get();
                                                let preview: String =
                                                    full.chars().take(1200).collect();
                                                if full.len() > preview.len() {
                                                    let more = language
                                                        .get()
                                                        .resolve()
                                                        .fmt_total_bytes_more(full.len());
                                                    format!("{preview}\n{more}")
                                                } else {
                                                    preview
                                                }
                                            })
                                            .text_size(px(11.0))
                                            .text_color(Palette::TEXT_PRIMARY),
                                        ),
                                    ),
                                ),
                            )
                    },
                )),
        )
}
