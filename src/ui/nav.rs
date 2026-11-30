//! Adaptive cross-platform navigation:
//! - Wide surfaces (macOS, Windows, Linux, iPad, Android tablets, Web desktop): Left vertical
//!   sidebar rail with leading accent indicator bar and live shield status.
//! - Compact surfaces (iPhone, Android phones, narrow windows): Minimalist canvas header and
//!   floating pill NavigationDock.

use nsh_base::{button, tab, tabs};
use nsh_core::{geometry::Axis, prelude::*};

use crate::{
    state::{AppAppearance, AppController, AppTab},
    ui::{
        icons::{
            BRAND_SHIELD, ICON_MOON, ICON_SUN, NAV_ACTIVITY, NAV_ACTIVITY_FILLED, NAV_DASHBOARD,
            NAV_DASHBOARD_FILLED, NAV_FILTERS, NAV_FILTERS_FILLED, NAV_SETTINGS,
            NAV_SETTINGS_FILLED, SCALLOP_8_BG, glyph, glyph_reactive, svg_inline,
        },
        motion::{
            DURATION_FEEDBACK_MS, DURATION_STATE_MS, active_icon_pop, directional_tab_motion,
            icon_flip_on_change, live_dot_opacity, scallop_medallion_rotate,
        },
        theme::{
            Leading, PAGE_MAX_WIDTH, Palette, Radius, Tracking, Type, format_count, gutter_px,
            is_compact_height, is_ultra_narrow, is_wide_layout, sidebar_width,
        },
    },
};

const NAV_ITEMS: [(AppTab, &str, &str, &str); 4] = [
    (
        AppTab::Protection,
        "Protection",
        NAV_DASHBOARD,
        NAV_DASHBOARD_FILLED,
    ),
    (AppTab::Filters, "Filters", NAV_FILTERS, NAV_FILTERS_FILLED),
    (
        AppTab::Activity,
        "Activity",
        NAV_ACTIVITY,
        NAV_ACTIVITY_FILLED,
    ),
    (
        AppTab::Settings,
        "Settings",
        NAV_SETTINGS,
        NAV_SETTINGS_FILLED,
    ),
];

/// Desktop / Tablet left navigation sidebar (`w(px(208.0))`) with vertical accent
/// selection indicator, filled active glyphs, scrollable nav rail, and bottom shield status summary.
pub fn desktop_sidebar(ctrl: AppController) -> impl IntoElement {
    let active = ctrl.active_tab;
    let enabled = ctrl.protection_enabled;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let is_macos = ctrl.platform.os == nsh_core::platform::Os::MacOs;
    let is_desktop = ctrl.platform.is_desktop;
    let engine_stats = ctrl.engine_stats;
    let status_ctrl = ctrl.clone();

    let live_dot_op = live_dot_opacity(enabled);
    let medallion_rot = scallop_medallion_rotate(enabled);

    view()
        .w(move || px(sidebar_width()))
        .flex_shrink_0()
        .bg(Palette::SIDEBAR)
        .border_r_1()
        .border_color(Palette::BORDER)
        .pt_safe_area_plus(px(12.0))
        .pb_safe_area_plus(px(12.0))
        .style_when(is_compact_height, |s| {
            s.pt_safe_area_plus(px(8.0)).pb_safe_area_plus(px(8.0))
        })
        .pl_safe_area_plus(px(12.0))
        .pr_3()
        .justify_between()
        .gap(move || px(if is_compact_height() { 8.0 } else { 12.0 }))
        .child(
            scroll().flex_1().child(
                view()
                    .gap(move || px(if is_compact_height() { 10.0 } else { 16.0 }))
                    .child(
                        // Brand header with scalloped medallion.
                        view()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .px_2()
                            .py_1()
                            .child(
                                view()
                                    .relative()
                                    .w(px(30.0))
                                    .h(px(30.0))
                                    .flex_shrink_0()
                                    .items_center()
                                    .justify_center()
                                    .child(
                                        view()
                                            .absolute()
                                            .w(px(30.0))
                                            .h(px(30.0))
                                            .items_center()
                                            .justify_center()
                                            .bind_rotate(&medallion_rot)
                                            .child(
                                                svg_inline(SCALLOP_8_BG)
                                                    .w(px(30.0))
                                                    .h(px(30.0))
                                                    .text_color(move || {
                                                        accent.get().tokens().primary
                                                    })
                                                    .transition_colors()
                                                    .duration(DURATION_STATE_MS),
                                            ),
                                    )
                                    .child(glyph(BRAND_SHIELD, 17.0, move || {
                                        accent.get().tokens().on_primary
                                    })),
                            )
                            .child(
                                text("AdShield")
                                    .text_size(px(Type::BRAND))
                                    .letter_spacing(px(Tracking::HERO))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(Palette::TEXT_PRIMARY),
                            ),
                    )
                    .child(
                        tabs()
                            .orientation(Some(Axis::Vertical))
                            .accessibility_label(Some("Primary Navigation".into()))
                            // Spring-gliding active row card behind sidebar tabs.
                            .indicator_style(|s| {
                                s.left_0()
                                    .right_0()
                                    .rounded(px(Radius::ROW))
                                    .border_curve(BorderCurve::Continuous)
                                    .bg(Palette::CARD)
                                    .shadow_xs()
                            })
                            .relative()
                            .gap_1()
                            .children(NAV_ITEMS.into_iter().map(
                                move |(kind, label, outline_svg, filled_svg)| {
                                    let select_ctrl = ctrl.clone();

                                    tab()
                                        .selected(move || active.get() == kind)
                                        .accessibility_label(Some(label.into()))
                                        .on_press(move || {
                                            select_ctrl.active_tab.set(kind);
                                            if matches!(kind, AppTab::Activity | AppTab::Protection)
                                            {
                                                select_ctrl.refresh_telemetry();
                                            }
                                            haptic(Haptic::Selection);
                                        })
                                        .cursor_pointer()
                                        .flex_row()
                                        .items_center()
                                        .min_h(px(42.0))
                                        .gap_2()
                                        .px_2()
                                        .py_2()
                                        .rounded(px(Radius::ROW))
                                        .border_curve(BorderCurve::Continuous)
                                        .bg(AdaptiveColor::TRANSPARENT)
                                        .transition_colors()
                                        .duration(DURATION_FEEDBACK_MS)
                                        .ease_bezier(0.16, 1.0, 0.3, 1.0)
                                        .hover(move |s| {
                                            s.bg(move || {
                                                if active.get() == kind {
                                                    AdaptiveColor::TRANSPARENT
                                                } else {
                                                    Palette::SIDEBAR_HOVER
                                                }
                                            })
                                        })
                                        .focus_visible(move |s| {
                                            s.ring(px(2.0))
                                                .ring_color(move || accent.get().tokens().primary)
                                                .ring_offset(px(1.5))
                                        })
                                        .child(
                                            // Vertical accent selection indicator pill.
                                            view()
                                                .w(px(3.5))
                                                .h(px(18.0))
                                                .rounded_full()
                                                .bg(move || accent.get().tokens().primary)
                                                .transition()
                                                .duration(DURATION_STATE_MS)
                                                .ease_bezier(0.16, 1.0, 0.3, 1.0)
                                                .style_when(
                                                    move || active.get() != kind,
                                                    |s| s.opacity(0.0).scale_y(0.25),
                                                ),
                                        )
                                        .child(
                                            glyph_reactive(
                                                move || {
                                                    if active.get() == kind {
                                                        filled_svg
                                                    } else {
                                                        outline_svg
                                                    }
                                                },
                                                18.0,
                                                move || {
                                                    if active.get() == kind {
                                                        accent.get().tokens().primary
                                                    } else {
                                                        Palette::TEXT_SECONDARY
                                                    }
                                                },
                                            )
                                            .transition_colors()
                                            .duration(DURATION_FEEDBACK_MS),
                                        )
                                        .child(
                                            view().flex_1().min_w(px(0.0)).child(
                                                text(move || {
                                                    language.get().resolve().tab_label(kind)
                                                })
                                                .truncate()
                                                .text_size(px(Type::BODY))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(move || {
                                                    if active.get() == kind {
                                                        Palette::TEXT_PRIMARY
                                                    } else {
                                                        Palette::TEXT_SECONDARY
                                                    }
                                                })
                                                .transition_colors()
                                                .duration(DURATION_FEEDBACK_MS),
                                            ),
                                        )
                                },
                            )),
                    ),
            ),
        )
        .child(
            // Bottom compact clickable sidebar status summary linking straight to Protection.
            button()
                .accessibility_label(Some("Open Protection Status".into()))
                .on_press(move || {
                    status_ctrl.active_tab.set(AppTab::Protection);
                    status_ctrl.refresh_telemetry();
                    haptic(Haptic::Selection);
                })
                .cursor_pointer()
                .rounded(px(Radius::TILE))
                .border_curve(BorderCurve::Continuous)
                .bg(Palette::CARD)
                .p_3()
                .gap_1()
                .transition()
                .duration(DURATION_FEEDBACK_MS)
                .ease_bezier(0.16, 1.0, 0.3, 1.0)
                .hover(|s| s.bg(Palette::CARD_HOVER))
                .active(|s| s.scale(0.97).opacity(0.86))
                .focus_visible(move |s| {
                    s.ring(px(2.0))
                        .ring_color(move || accent.get().tokens().primary)
                })
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(
                            view()
                                .w(px(7.0))
                                .h(px(7.0))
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
                            text(move || language.get().resolve().sidebar_status(enabled.get()))
                                .text_size(px(Type::LABEL))
                                .line_height(px(Leading::LABEL))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(Palette::TEXT_PRIMARY),
                        ),
                )
                .child(
                    text(move || {
                        let lang = language.get().resolve();
                        if is_desktop {
                            lang.sidebar_hotkey(is_macos).to_owned()
                        } else {
                            format!(
                                "{} {}",
                                format_count(engine_stats.get().total_dns_rules()),
                                lang.active_rules_label()
                            )
                        }
                    })
                    .truncate()
                    .text_size(px(Type::CAPTION))
                    .line_height(px(Leading::CAPTION))
                    .tabular_nums()
                    .text_color(Palette::TEXT_MUTED),
                ),
        )
}

/// Clean top header sitting directly on the page canvas (no boxy navbar divider).
pub fn top_header(ctrl: AppController) -> impl IntoElement {
    let active_tab = ctrl.active_tab;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let theme_ctrl = ctrl.clone();
    let layout_ctrl = ctrl.clone();

    let (theme_rot, theme_scale, theme_op) = icon_flip_on_change(dark);
    let (title_op, title_tx) = directional_tab_motion(active_tab, AppTab::index, 8.0);

    view()
        .w_full()
        .items_center()
        .px(move || px(gutter_px()))
        .pt(move || {
            if is_compact_height() {
                px(6.0)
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
        .on_layout(move |frame: &Bounds<Points>| {
            layout_ctrl.header_bottom_y.set(frame.size.height.0);
        })
        .child(
            view()
                .w_full()
                .max_w(px(PAGE_MAX_WIDTH))
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .overflow_hidden()
                        .bind_opacity(&title_op)
                        .bind_translate_x(&title_tx)
                        .child(
                            text(move || {
                                language
                                    .get()
                                    .resolve()
                                    .page_title(active_tab.get(), is_wide_layout())
                            })
                            .truncate()
                            .text_size(move || {
                                px(if is_compact_height() {
                                    20.0
                                } else {
                                    Type::PAGE_TITLE
                                })
                            })
                            .line_height(move || {
                                px(if is_compact_height() {
                                    26.0
                                } else {
                                    Leading::PAGE_TITLE
                                })
                            })
                            .letter_spacing(px(Tracking::PAGE_TITLE))
                            .font_weight(FontWeight::BOLD)
                            .text_color(Palette::TEXT_PRIMARY),
                        ),
                )
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .flex_shrink_0()
                        // Circular quick appearance toggle button (48pt hit area).
                        .child(
                            button()
                                .accessibility_label(Some("Quick toggle appearance".into()))
                                .on_press(move || {
                                    let next = if dark() {
                                        AppAppearance::Light
                                    } else {
                                        AppAppearance::Dark
                                    };
                                    theme_ctrl.select_appearance(next);
                                })
                                .cursor_pointer()
                                .w(move || px(if is_compact_height() { 36.0 } else { 40.0 }))
                                .h(move || px(if is_compact_height() { 36.0 } else { 40.0 }))
                                .hit_slop(EdgeInsets::all(px(6.0)))
                                .rounded_full()
                                .bg(Palette::CARD)
                                .border_1()
                                .border_color(Palette::CARD_RING)
                                .shadow_xs()
                                .items_center()
                                .justify_center()
                                .transition()
                                .duration(DURATION_FEEDBACK_MS)
                                .ease_bezier(0.16, 1.0, 0.3, 1.0)
                                .hover(|s| s.bg(Palette::CARD_HOVER))
                                .active(|s| s.scale(0.92).opacity(0.8))
                                .focus_visible(move |s| {
                                    s.ring(px(2.0))
                                        .ring_color(move || accent.get().tokens().primary)
                                        .ring_offset(px(2.0))
                                })
                                .child(
                                    view()
                                        .items_center()
                                        .justify_center()
                                        .bind_rotate(&theme_rot)
                                        .bind_scale(&theme_scale)
                                        .bind_opacity(&theme_op)
                                        .child(glyph_reactive(
                                            move || {
                                                if dark() { ICON_SUN } else { ICON_MOON }
                                            },
                                            16.0,
                                            Palette::TEXT_PRIMARY,
                                        )),
                                ),
                        ),
                ),
        )
}

/// Floating capsule bottom NavigationDock for compact mobile & narrow viewports.
pub fn bottom_nav(ctrl: AppController) -> impl IntoElement {
    let active = ctrl.active_tab;
    let accent = ctrl.accent;
    let language = ctrl.language;

    view()
        .px(move || if is_ultra_narrow() { px(8.0) } else { px(12.0) })
        .pt_1()
        .pb_safe_area_plus(px(8.0))
        .style_when(is_compact_height, |s| s.pb_safe_area_plus(px(4.0)))
        .child(
            view()
                .rounded(px(Radius::DOCK))
                .border_curve(BorderCurve::Continuous)
                .bg(Palette::DOCK)
                .border_1()
                .border_color(Palette::CARD_RING)
                .shadow_md()
                .px_2()
                .py(move || {
                    if is_compact_height() {
                        px(6.0)
                    } else {
                        px(8.0)
                    }
                })
                .child(
                    tabs()
                        .orientation(Some(Axis::Horizontal))
                        .accessibility_label(Some("Primary Navigation".into()))
                        // Native spring-gliding accent halo inside the floating NavigationDock.
                        .indicator_style(move |s| {
                            s.top_0()
                                .bottom_0()
                                .rounded(px(Radius::DOCK_HALO))
                                .border_curve(BorderCurve::Continuous)
                                .bg(move || accent.get().tokens().soft)
                        })
                        .relative()
                        .flex_row()
                        .gap_1()
                        .children(NAV_ITEMS.into_iter().map(
                            move |(kind, label, outline_svg, filled_svg)| {
                                let select_ctrl = ctrl.clone();
                                let icon_pop = active_icon_pop(move || active.get() == kind);

                                tab()
                                    .selected(move || active.get() == kind)
                                    .accessibility_label(Some(label.into()))
                                    .on_press(move || {
                                        select_ctrl.active_tab.set(kind);
                                        if matches!(kind, AppTab::Activity | AppTab::Protection) {
                                            select_ctrl.refresh_telemetry();
                                        }
                                        haptic(Haptic::Selection);
                                    })
                                    .cursor_pointer()
                                    .flex_1()
                                    .min_w(px(0.0))
                                    .min_h(px(46.0))
                                    .py_1()
                                    .px_1()
                                    .rounded(px(Radius::DOCK_HALO))
                                    .border_curve(BorderCurve::Continuous)
                                    .items_center()
                                    .justify_center()
                                    .gap_1()
                                    .bg(AdaptiveColor::TRANSPARENT)
                                    .transition()
                                    .duration(DURATION_FEEDBACK_MS)
                                    .ease_bezier(0.16, 1.0, 0.3, 1.0)
                                    .active(|s| s.scale(0.93).opacity(0.84))
                                    .focus_visible(move |s| {
                                        s.ring(px(2.0))
                                            .ring_color(move || accent.get().tokens().primary)
                                    })
                                    .child(
                                        view()
                                            .items_center()
                                            .justify_center()
                                            .bind_scale(&icon_pop)
                                            .child(
                                                glyph_reactive(
                                                    move || {
                                                        if active.get() == kind {
                                                            filled_svg
                                                        } else {
                                                            outline_svg
                                                        }
                                                    },
                                                    20.0,
                                                    move || {
                                                        if active.get() == kind {
                                                            accent.get().tokens().primary
                                                        } else {
                                                            Palette::TEXT_MUTED
                                                        }
                                                    },
                                                )
                                                .transition_colors()
                                                .duration(DURATION_FEEDBACK_MS),
                                            ),
                                    )
                                    .child(
                                        text(move || language.get().resolve().tab_label(kind))
                                            .truncate()
                                            .text_size(px(Type::CAPTION))
                                            .line_height(px(Leading::CAPTION))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(move || {
                                                if active.get() == kind {
                                                    accent.get().tokens().primary
                                                } else {
                                                    Palette::TEXT_MUTED
                                                }
                                            })
                                            .transition_colors()
                                            .duration(DURATION_FEEDBACK_MS),
                                    )
                            },
                        )),
                ),
        )
}
