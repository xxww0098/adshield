//! FlClash-inspired Material You + Apple-refined design system for AdShield.
//!
//! Features warm/cool tonal surface elevation (page -> card -> tone -> inset),
//! continuous squircle corners (`BorderCurve::Continuous`), dynamic Material You
//! accent seeds (`ThemeAccent`), FlClash `ConnectedButtonGroup` segmented controls,
//! and custom-styled pill switches and inputs.

use nsh_base::{button, input, switch, theme};
use nsh_core::{BoxShadow, Color, prelude::*};

use crate::{
    state::ThemeAccent,
    ui::{
        icons::{ICON_CHEVRON_DOWN, ICON_CHEVRON_UP, glyph, glyph_reactive},
        motion::{DURATION_FEEDBACK_MS, DURATION_STATE_MS},
    },
};

/// Documented 4pt-base spacing scale establishing deliberate tight/generous cadence.
pub struct Space;

impl Space {
    /// Tight internal pairing (icon-to-label, title-to-subtitle): `4pt`.
    pub const TIGHT: f32 = 4.0;
    /// Sibling control and grouped list-row rhythm: `8pt`.
    pub const ITEM: f32 = 8.0;
    /// Inner card separation between distinct blocks: `14pt`.
    pub const CARD: f32 = 14.0;
    /// Generous separation between top-level cards and sections: `20pt`.
    pub const SECTION: f32 = 20.0;
}

/// Core neutral and semantic tokens matching FlClash's light (cool pearl) and
/// dark (warm obsidian) tonal surface hierarchy.
pub struct Palette;

impl Palette {
    /// Page ground (`SurfaceLevel.page`): airy cool pearl in light, deep espresso obsidian in dark.
    pub const CANVAS: AdaptiveColor = AdaptiveColor::rgb(0xF2F4F8, 0x12100E);
    /// Desktop / Tablet left navigation sidebar (`flclash` frosted neutral rail).
    pub const SIDEBAR: AdaptiveColor = AdaptiveColor::rgb(0xEAECEF, 0x181513);
    /// Subtle hover wash on sidebar navigation items.
    pub const SIDEBAR_HOVER: AdaptiveColor = AdaptiveColor::rgb(0xE1E5EC, 0x221E1B);
    /// Primary elevated card (`SurfaceLevel.card`): pure crisp white in light, warm charcoal in dark.
    pub const CARD: AdaptiveColor = AdaptiveColor::rgb(0xFFFFFF, 0x1E1B18);
    /// Subtle tonal hover lift for card-surface buttons.
    pub const CARD_HOVER: AdaptiveColor = AdaptiveColor::rgb(0xF6F8FB, 0x26221E);
    /// Floating dock surface (slightly lifted pill surface).
    pub const DOCK: AdaptiveColor = AdaptiveColor::rgb(0xFFFFFF, 0x221F1C);
    /// Recessed inner tile (`SurfaceLevel.block` / `tone`): nested metric cards & inactive pills.
    pub const TONE: AdaptiveColor = AdaptiveColor::rgb(0xF2F4F8, 0x292521);
    /// Subtle tonal hover lift for recessed pills and chips.
    pub const TONE_HOVER: AdaptiveColor = AdaptiveColor::rgb(0xE6EBF3, 0x342F2A);
    /// Slightly deeper inset surface (`SurfaceLevel.inset`): text inputs & code previews.
    pub const SURFACE_ALT: AdaptiveColor = AdaptiveColor::rgb(0xECEFF5, 0x2F2B26);
    /// Subtle hairline border / divider.
    pub const BORDER: AdaptiveColor = AdaptiveColor::rgb(0xE6EAF2, 0x2E2924);
    /// Ultra-faint card edge so dark-mode cards keep crisp geometry without harsh outlines.
    pub const CARD_RING: AdaptiveColor = AdaptiveColor::rgb(0xEEF1F6, 0x2A2520);
    /// High-contrast primary ink.
    pub const TEXT_PRIMARY: AdaptiveColor = AdaptiveColor::rgb(0x111827, 0xF5F2EE);
    /// Secondary ink.
    pub const TEXT_SECONDARY: AdaptiveColor = AdaptiveColor::rgb(0x4B5563, 0xB8B0A6);
    /// Muted caption ink.
    pub const TEXT_MUTED: AdaptiveColor = AdaptiveColor::rgb(0x6B7280, 0x958D84);

    /// FlClash vibrant running pill (`• Running`) harmonized with ALLOWED_SOFT.
    pub const RUNNING_BG: AdaptiveColor = AdaptiveColor::rgb(0xDCFCE7, 0x164E2E);
    /// High-contrast ink on `RUNNING_BG`.
    pub const RUNNING_FG: AdaptiveColor = AdaptiveColor::rgb(0x166534, 0xBBF7D0);
    /// Live green status indicator dot.
    pub const RUNNING_DOT: AdaptiveColor = AdaptiveColor::rgb(0x16A34A, 0x4ADE80);

    /// Paused / neutral slate pill.
    pub const SHIELD_PAUSED: AdaptiveColor = AdaptiveColor::rgb(0x64748B, 0x9CA3AF);
    /// Paused badge surface.
    pub const SHIELD_PAUSED_SOFT: AdaptiveColor = AdaptiveColor::rgb(0xE8ECF2, 0x2D2A27);

    /// Blocked alert rose/crimson.
    pub const BLOCKED: AdaptiveColor = AdaptiveColor::rgb(0xDC2626, 0xF87171);
    /// Blocked badge surface.
    pub const BLOCKED_SOFT: AdaptiveColor = AdaptiveColor::rgb(0xFEE2E2, 0x3D181B);

    /// Allowed / clean teal-green.
    pub const ALLOWED: AdaptiveColor = AdaptiveColor::rgb(0x0F766E, 0x34D399);
    /// Allowed badge surface.
    pub const ALLOWED_SOFT: AdaptiveColor = AdaptiveColor::rgb(0xDCFCE7, 0x133827);

    /// Warning / CNAME uncloaked amber.
    pub const AMBER: AdaptiveColor = AdaptiveColor::rgb(0xD97706, 0xFBBF24);
    /// Warning amber surface.
    pub const AMBER_SOFT: AdaptiveColor = AdaptiveColor::rgb(0xFEF3C7, 0x3B290C);

    /// Floating toast gradient top surface (`#FFFFFF` in light, elevated obsidian `#25211D` in dark).
    pub const TOAST_TOP: AdaptiveColor = AdaptiveColor::rgb(0xFFFFFF, 0x25211D);
    /// Floating toast gradient bottom surface (`#F7F9FC` in light, `#1D1A17` in dark).
    pub const TOAST_BOTTOM: AdaptiveColor = AdaptiveColor::rgb(0xF7F9FC, 0x1D1A17);
}

/// Crisp 1px toast hairline border (`rgba(214, 219, 227, 0.95)` light, subtle warm edge dark).
#[must_use]
pub fn toast_border() -> AdaptiveColor {
    AdaptiveColor::new(rgba(0xD6DBE3F2), rgba(0x38322CF2))
}

/// Translucent sheen band highlight (stronger in light, fainter in dark).
#[must_use]
pub fn sheen_color() -> AdaptiveColor {
    AdaptiveColor::new(rgba(0xFFFFFF70), rgba(0xFFFFFF22))
}

/// Multi-layer diffuse shadow for floating top-center toast.
#[must_use]
pub fn toast_shadows() -> [BoxShadow; 2] {
    [
        BoxShadow {
            offset_x: px(0.0),
            offset_y: px(16.0),
            blur: px(36.0),
            spread: px(0.0),
            color: Color::from(rgba(0x11182714)),
            inset: false,
        },
        BoxShadow {
            offset_x: px(0.0),
            offset_y: px(3.0),
            blur: px(10.0),
            spread: px(0.0),
            color: Color::from(rgba(0x1118270D)),
            inset: false,
        },
    ]
}

/// Front-most notification card deep shadow when stacked.
#[must_use]
pub fn notif_front_shadows() -> [BoxShadow; 2] {
    [
        BoxShadow {
            offset_x: px(0.0),
            offset_y: px(18.0),
            blur: px(40.0),
            spread: px(0.0),
            color: Color::from(rgba(0x11182718)),
            inset: false,
        },
        BoxShadow {
            offset_x: px(0.0),
            offset_y: px(4.0),
            blur: px(12.0),
            spread: px(0.0),
            color: Color::from(rgba(0x1118270E)),
            inset: false,
        },
    ]
}

/// Subtle list-mode shadow when notifications are expanded so no shadow bleeds over the next card.
#[must_use]
pub fn notif_list_shadows() -> [BoxShadow; 1] {
    [BoxShadow {
        offset_x: px(0.0),
        offset_y: px(2.0),
        blur: px(8.0),
        spread: px(0.0),
        color: Color::from(rgba(0x1118270A)),
        inset: false,
    }]
}

/// Resolved Material You accent role tokens for a [`ThemeAccent`].
#[derive(Debug, Clone, Copy)]
pub struct AccentTokens {
    /// Primary interactive accent (scalloped hero toggle, active segmented pills, active dock icon).
    pub primary: AdaptiveColor,
    /// High-contrast ink painted on top of `primary`.
    pub on_primary: AdaptiveColor,
    /// Soft tinted container wash (active dock halo, hero right-side wave backdrop, active list tile).
    pub soft: AdaptiveColor,
    /// Secondary softened curve stroke color (left sparkline series).
    pub series_muted: AdaptiveColor,
    /// Preview swatch color shown in Settings color picker.
    pub swatch: AdaptiveColor,
    /// Tailwind checked-track class for `nsh_base::switch`.
    pub switch_checked_class: &'static str,
}

impl ThemeAccent {
    /// Returns the FlClash Material You tonal tokens for this accent seed.
    #[must_use]
    pub const fn tokens(self) -> AccentTokens {
        match self {
            // Exact FlClash preview signature: Cobalt Azure in Light, Warm Tangerine in Dark!
            Self::Adaptive => AccentTokens {
                primary: AdaptiveColor::rgb(0x0A7AFF, 0xF99D3B),
                on_primary: AdaptiveColor::rgb(0xFFFFFF, 0x1F1306),
                soft: AdaptiveColor::rgb(0xE6F1FF, 0x33271A),
                series_muted: AdaptiveColor::rgb(0x7AB8FF, 0x996B3D),
                swatch: AdaptiveColor::rgb(0x0A7AFF, 0xF99D3B),
                switch_checked_class: "checked:bg-[#0A7AFF] dark:checked:bg-[#F99D3B]",
            },
            Self::Blue => AccentTokens {
                primary: AdaptiveColor::rgb(0x0A7AFF, 0x4EA1FF),
                on_primary: AdaptiveColor::rgb(0xFFFFFF, 0x081B33),
                soft: AdaptiveColor::rgb(0xE6F1FF, 0x172A40),
                series_muted: AdaptiveColor::rgb(0x7AB8FF, 0x3A6EA6),
                swatch: AdaptiveColor::rgb(0x0A7AFF, 0x4EA1FF),
                switch_checked_class: "checked:bg-[#0A7AFF] dark:checked:bg-[#4EA1FF]",
            },
            Self::Amber => AccentTokens {
                primary: AdaptiveColor::rgb(0xEA7B12, 0xF99D3B),
                on_primary: AdaptiveColor::rgb(0xFFFFFF, 0x1F1306),
                soft: AdaptiveColor::rgb(0xFFF1E2, 0x33271A),
                series_muted: AdaptiveColor::rgb(0xF5B576, 0x996B3D),
                swatch: AdaptiveColor::rgb(0xEA7B12, 0xF99D3B),
                switch_checked_class: "checked:bg-[#EA7B12] dark:checked:bg-[#F99D3B]",
            },
            Self::Emerald => AccentTokens {
                primary: AdaptiveColor::rgb(0x059669, 0x34D399),
                on_primary: AdaptiveColor::rgb(0xFFFFFF, 0x052E1C),
                soft: AdaptiveColor::rgb(0xE6FAF2, 0x143326),
                series_muted: AdaptiveColor::rgb(0x6EE7B7, 0x2E8A68),
                swatch: AdaptiveColor::rgb(0x059669, 0x34D399),
                switch_checked_class: "checked:bg-[#059669] dark:checked:bg-[#34D399]",
            },
            Self::Violet => AccentTokens {
                primary: AdaptiveColor::rgb(0x6D4AFF, 0xA78BFA),
                on_primary: AdaptiveColor::rgb(0xFFFFFF, 0x1A0F3D),
                soft: AdaptiveColor::rgb(0xEFEAFF, 0x271F3D),
                series_muted: AdaptiveColor::rgb(0xB39DFF, 0x6E5B9E),
                swatch: AdaptiveColor::rgb(0x6D4AFF, 0xA78BFA),
                switch_checked_class: "checked:bg-[#6D4AFF] dark:checked:bg-[#A78BFA]",
            },
        }
    }
}

/// FlClash primary elevated card (`24px` continuous squircle corners, soft diffuse shadow, subtle edge).
pub fn card() -> View {
    view()
        .rounded(px(24.0))
        .border_curve(BorderCurve::Continuous)
        .bg(Palette::CARD)
        .border_1()
        .border_color(Palette::CARD_RING)
        .shadow_sm()
        .p_4()
}

/// FlClash recessed inner block tile (`SurfaceLevel.block`, `16px` continuous corners).
pub fn tone_tile() -> View {
    view()
        .rounded(px(16.0))
        .border_curve(BorderCurve::Continuous)
        .bg(Palette::TONE)
        .p_3()
}

/// Subtle 1px horizontal divider inside cards.
pub fn divider() -> View {
    view().h(px(1.0)).w_full().bg(Palette::BORDER)
}

/// FlClash card header with crisp 16px vector icon and clean sentence-case title (no all-caps kicker).
pub fn card_header(
    icon_svg: &'static str,
    title: impl IntoReactive<SharedString>,
) -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .gap_2()
        .child(glyph(icon_svg, 16.0, Palette::TEXT_SECONDARY))
        .child(
            text(title)
                .text_size(px(14.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(Palette::TEXT_PRIMARY),
        )
}

/// Centered max-width scrollable page body with responsive gutters and generous section rhythm.
pub fn page_scroll_body(max_width: f32, content: impl IntoElement) -> impl IntoElement {
    view()
        .w_full()
        .items_center()
        .px(move || if is_wide_layout() { px(24.0) } else { px(16.0) })
        .pt_2()
        .pb(move || if is_wide_layout() { px(28.0) } else { px(20.0) })
        .child(
            view()
                .w_full()
                .max_w(px(max_width))
                .gap(px(Space::SECTION))
                .child(content),
        )
}

/// Clean Settings / screen group heading sitting directly on the page canvas.
pub fn section_heading(title: impl IntoReactive<SharedString>) -> impl IntoElement {
    view().px_1().pt_1().child(
        text(title)
            .text_size(px(12.0))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(Palette::TEXT_SECONDARY),
    )
}

/// Compact pill status badge matching FlClash's soft rounded chips.
pub fn badge(
    label: impl IntoReactive<SharedString>,
    fg: impl IntoReactive<AdaptiveColor>,
    bg: impl IntoReactive<AdaptiveColor>,
) -> impl IntoElement {
    view()
        .flex_shrink_0()
        .px_2()
        .py_1()
        .rounded_full()
        .bg(bg)
        .transition_colors()
        .duration(DURATION_STATE_MS)
        .ease_bezier(0.16, 1.0, 0.3, 1.0)
        .child(
            text(label)
                .truncate()
                .text_size(px(11.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(fg)
                .transition_colors()
                .duration(DURATION_STATE_MS),
        )
}

/// FlClash pill action button (filled accent primary or soft recessed secondary).
pub fn action_button(
    title: impl IntoReactive<SharedString>,
    accessibility_label: impl Into<SharedString>,
    primary: bool,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    button()
        .accessibility_label(Some(accessibility_label.into()))
        .on_press(on_press)
        .cursor_pointer()
        .flex_shrink_0()
        .min_h(px(36.0))
        .hit_slop(EdgeInsets::all(px(4.0)))
        .px_4()
        .py_2()
        .rounded_full()
        .bg(move || {
            if primary {
                accent.get().tokens().primary
            } else {
                Palette::CARD
            }
        })
        .border_1()
        .border_color(move || {
            if primary {
                AdaptiveColor::TRANSPARENT
            } else {
                Palette::BORDER
            }
        })
        .items_center()
        .justify_center()
        .transition()
        .duration(DURATION_FEEDBACK_MS)
        .ease_bezier(0.16, 1.0, 0.3, 1.0)
        .hover(move |s| {
            if primary {
                s.opacity(0.92)
            } else {
                s.bg(Palette::CARD_HOVER)
            }
        })
        .active(|s| s.scale(0.97).opacity(0.82))
        .focus_visible(move |s| {
            s.ring(px(2.0))
                .ring_color(move || accent.get().tokens().primary)
                .ring_offset(px(2.0))
        })
        .child(
            text(title)
                .text_size(px(13.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || {
                    if primary {
                        accent.get().tokens().on_primary
                    } else {
                        Palette::TEXT_PRIMARY
                    }
                })
                .transition_colors()
                .duration(DURATION_FEEDBACK_MS),
        )
}

/// Subtle caution/destructive secondary pill button (e.g. Reset Defaults).
pub fn danger_action_button(
    title: impl IntoReactive<SharedString>,
    accessibility_label: impl Into<SharedString>,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    button()
        .accessibility_label(Some(accessibility_label.into()))
        .on_press(on_press)
        .cursor_pointer()
        .flex_shrink_0()
        .min_h(px(36.0))
        .hit_slop(EdgeInsets::all(px(4.0)))
        .px_4()
        .py_2()
        .rounded_full()
        .bg(Palette::BLOCKED_SOFT)
        .border_1()
        .border_color(Palette::CARD_RING)
        .items_center()
        .justify_center()
        .transition()
        .duration(DURATION_FEEDBACK_MS)
        .ease_bezier(0.16, 1.0, 0.3, 1.0)
        .hover(|s| s.opacity(0.88))
        .active(|s| s.scale(0.97).opacity(0.80))
        .focus_visible(move |s| {
            s.ring(px(2.0))
                .ring_color(move || accent.get().tokens().primary)
                .ring_offset(px(2.0))
        })
        .child(
            text(title)
                .text_size(px(13.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(Palette::BLOCKED),
        )
}

/// FlClash pill action button with leading 14px vector icon.
pub fn icon_action_button(
    icon_svg: &'static str,
    title: impl IntoReactive<SharedString>,
    accessibility_label: impl Into<SharedString>,
    primary: bool,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    button()
        .accessibility_label(Some(accessibility_label.into()))
        .on_press(on_press)
        .cursor_pointer()
        .flex_shrink_0()
        .min_h(px(36.0))
        .hit_slop(EdgeInsets::all(px(4.0)))
        .flex_row()
        .gap_1()
        .px_3()
        .py_2()
        .rounded_full()
        .bg(move || {
            if primary {
                accent.get().tokens().primary
            } else {
                Palette::CARD
            }
        })
        .border_1()
        .border_color(move || {
            if primary {
                AdaptiveColor::TRANSPARENT
            } else {
                Palette::BORDER
            }
        })
        .items_center()
        .justify_center()
        .transition()
        .duration(DURATION_FEEDBACK_MS)
        .ease_bezier(0.16, 1.0, 0.3, 1.0)
        .hover(move |s| {
            if primary {
                s.opacity(0.92)
            } else {
                s.bg(Palette::CARD_HOVER)
            }
        })
        .active(|s| s.scale(0.97).opacity(0.82))
        .focus_visible(move |s| {
            s.ring(px(2.0))
                .ring_color(move || accent.get().tokens().primary)
                .ring_offset(px(2.0))
        })
        .child(glyph(icon_svg, 14.0, move || {
            if primary {
                accent.get().tokens().on_primary
            } else {
                Palette::TEXT_SECONDARY
            }
        }))
        .child(
            text(title)
                .text_size(px(12.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || {
                    if primary {
                        accent.get().tokens().on_primary
                    } else {
                        Palette::TEXT_PRIMARY
                    }
                })
                .transition_colors()
                .duration(DURATION_FEEDBACK_MS),
        )
}

/// Segment position inside a FlClash `ConnectedButtonGroup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentPos {
    First,
    Middle,
    Last,
}

/// FlClash `ConnectedButton` (exact geometry from `outbound_mode.dart`:
/// outer ends use `22px` continuous radius, inner joints use `10px`, and the
/// active segment morphs into a solid primary full-pill capsule).
pub fn connected_segment(
    icon_svg: Option<&'static str>,
    title: impl IntoReactive<SharedString>,
    accessibility_label: impl Into<SharedString>,
    pos: SegmentPos,
    selected: impl Fn() -> bool + Copy + 'static,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let outer = px(22.0);
    let inner = px(10.0);

    let tl = move || {
        if selected() || pos == SegmentPos::First {
            outer
        } else {
            inner
        }
    };
    let bl = move || {
        if selected() || pos == SegmentPos::First {
            outer
        } else {
            inner
        }
    };
    let tr = move || {
        if selected() || pos == SegmentPos::Last {
            outer
        } else {
            inner
        }
    };
    let br = move || {
        if selected() || pos == SegmentPos::Last {
            outer
        } else {
            inner
        }
    };

    button()
        .selected(selected)
        .accessibility_label(Some(accessibility_label.into()))
        .on_press(on_press)
        .cursor_pointer()
        .flex_1()
        .min_w(px(0.0))
        .min_h(px(40.0))
        .hit_slop(EdgeInsets::from([px(2.0), px(4.0), px(2.0), px(4.0)]))
        .py_2()
        .px(move || if is_wide_layout() { px(8.0) } else { px(6.0) })
        .border_curve(BorderCurve::Continuous)
        .rounded_tl(tl)
        .rounded_bl(bl)
        .rounded_tr(tr)
        .rounded_br(br)
        .items_center()
        .justify_center()
        .gap_1()
        .bg(move || {
            if selected() {
                accent.get().tokens().primary
            } else {
                Palette::TONE
            }
        })
        // Native shape + color morph: inner joints smoothly expand 10px -> 22px into a capsule.
        .transition_all()
        .duration(DURATION_STATE_MS)
        .ease_bezier(0.16, 1.0, 0.3, 1.0)
        .hover(move |s| {
            s.bg(move || {
                if selected() {
                    accent.get().tokens().primary
                } else {
                    Palette::TONE_HOVER
                }
            })
        })
        .active(|s| s.scale(0.97).opacity(0.86))
        .focus_visible(move |s| {
            s.ring(px(2.0))
                .ring_color(move || accent.get().tokens().primary)
                .ring_offset(px(1.5))
        })
        .child(when(
            move || icon_svg.is_some(),
            move || {
                glyph(icon_svg.unwrap_or(""), 16.0, move || {
                    if selected() {
                        accent.get().tokens().on_primary
                    } else {
                        Palette::TEXT_SECONDARY
                    }
                })
                .transition_colors()
                .duration(DURATION_STATE_MS)
            },
        ))
        .child(
            text(title)
                .truncate()
                .text_size(px(12.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || {
                    if selected() {
                        accent.get().tokens().on_primary
                    } else {
                        Palette::TEXT_PRIMARY
                    }
                })
                .transition_colors()
                .duration(DURATION_STATE_MS),
        )
}

/// Accessible FlClash-style wide pill toggle switch (`48x28`) tinted with the active accent seed.
pub fn toggle_switch(
    checked: impl Fn() -> bool + 'static,
    accessibility_label: impl Into<SharedString>,
    accent: Signal<ThemeAccent>,
    on_change: impl Fn(bool) + 'static,
) -> impl IntoElement {
    switch()
        .checked(checked)
        .accessibility_label(Some(accessibility_label.into()))
        .on_change(move |val: &bool| on_change(*val))
        .hit_slop(EdgeInsets::all(px(6.0)))
        .cursor_pointer()
        .focus_visible(move |s| {
            s.rounded_full()
                .ring(px(2.0))
                .ring_color(move || accent.get().tokens().primary)
                .ring_offset(px(2.0))
        })
        .track_class(move || {
            let checked_cls = accent.get().tokens().switch_checked_class;
            Some(SharedString::from(format!(
                "w-[48px] h-[28px] rounded-full p-[3px] justify-center bg-[#CBD5E1] dark:bg-[#44403B] {checked_cls} transition-colors duration-200 ease-out"
            )))
        })
        .thumb_class(Some(
            "w-[22px] h-[22px] rounded-full bg-white shadow-xs translate-x-0 checked:translate-x-[20px] origin-left checked:origin-right active:scale-x-[1.16] transition-transform ease-spring-[580,40]"
                .into(),
        ))
}

/// FlClash recessed pill text input (`rounded(px(14.0))`, continuous curve, subtle focus/surface).
pub fn text_input(
    value: Signal<String>,
    placeholder: impl IntoReactive<String>,
    accessibility_label: &'static str,
    on_submit: impl Fn(&str) + 'static,
) -> Input {
    input()
        .label(accessibility_label)
        .value(value)
        .placeholder(placeholder)
        .placeholder_color(move || color(Palette::TEXT_MUTED))
        .auto_capitalize(AutoCapitalize::None)
        .auto_correct(false)
        .on_change(move |text: &str| value.set(text.to_owned()))
        .on_submit(on_submit)
        .flex_1()
        .min_w(px(0.0))
        .h(px(44.0))
        .px_3()
        .rounded(px(14.0))
        .border_curve(BorderCurve::Continuous)
        .border_1()
        .border_color(AdaptiveColor::TRANSPARENT)
        .bg(Palette::SURFACE_ALT)
        .transition_colors()
        .duration(DURATION_FEEDBACK_MS)
        .ease_bezier(0.16, 1.0, 0.3, 1.0)
        .focus(|s| s.bg(Palette::CARD).border_color(Palette::BORDER))
        .text_size(px(13.0))
        .text_color(move || theme().foreground)
}

/// Compact FlClash-style disclosure button used for progressive disclosure of advanced tools & settings.
#[allow(clippy::too_many_arguments)]
pub fn disclosure_button(
    icon_svg: &'static str,
    title: impl IntoReactive<SharedString>,
    subtitle: impl IntoReactive<SharedString>,
    summary_badge: impl Fn() -> Option<SharedString> + Copy + 'static,
    accessibility_label: &'static str,
    expanded: Signal<bool>,
    accent: Signal<ThemeAccent>,
) -> impl IntoElement {
    button()
        .selected(move || expanded.get())
        .accessibility_label(Some(accessibility_label.into()))
        .on_press(move || {
            expanded.set(!expanded.get_untracked());
            haptic(Haptic::Selection);
        })
        .cursor_pointer()
        .w_full()
        .p_4()
        .rounded(px(24.0))
        .border_curve(BorderCurve::Continuous)
        .bg(Palette::CARD)
        .border_1()
        .border_color(Palette::CARD_RING)
        .shadow_xs()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_3()
        .transition()
        .duration(DURATION_FEEDBACK_MS)
        .ease_bezier(0.16, 1.0, 0.3, 1.0)
        .hover(|s| s.bg(Palette::CARD_HOVER))
        .active(|s| s.scale(0.99).opacity(0.88))
        .focus_visible(move |s| {
            s.ring(px(2.0))
                .ring_color(move || accent.get().tokens().primary)
                .ring_offset(px(2.0))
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
                        .w(px(34.0))
                        .h(px(34.0))
                        .rounded(px(11.0))
                        .border_curve(BorderCurve::Continuous)
                        .flex_shrink_0()
                        .bg(Palette::TONE)
                        .items_center()
                        .justify_center()
                        .child(glyph(icon_svg, 16.0, Palette::TEXT_SECONDARY)),
                )
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .gap_1()
                        .child(
                            text(title)
                                .truncate()
                                .text_size(px(14.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(Palette::TEXT_PRIMARY),
                        )
                        .child(
                            text(subtitle)
                                .text_size(px(11.0))
                                .text_color(Palette::TEXT_MUTED),
                        ),
                ),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .flex_shrink_0()
                .child(when(
                    move || summary_badge().is_some(),
                    move || {
                        badge(
                            move || summary_badge().unwrap_or_default(),
                            Palette::TEXT_SECONDARY,
                            Palette::TONE,
                        )
                    },
                ))
                .child(glyph_reactive(
                    move || {
                        if expanded.get() {
                            ICON_CHEVRON_UP
                        } else {
                            ICON_CHEVRON_DOWN
                        }
                    },
                    16.0,
                    Palette::TEXT_MUTED,
                )),
        )
}

/// Inline validation error shown immediately beneath an input field.
pub fn inline_field_error(error: Signal<Option<String>>) -> impl IntoElement {
    when(
        move || error.get().is_some(),
        move || {
            view()
                .flex_row()
                .items_center()
                .gap_1()
                .px_1()
                .role(AccessibilityRole::Alert)
                .child(
                    text(move || error.get().unwrap_or_default())
                        .text_size(px(12.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(Palette::BLOCKED),
                )
        },
    )
}

/// Persistent in-card actionable failure banner kept on the originating card until fixed or dismissed.
pub fn card_error_banner(
    error: Signal<Option<String>>,
    action_label: impl Fn() -> SharedString + Copy + 'static,
    on_action: impl Fn() + Clone + 'static,
    on_dismiss: impl Fn() + Clone + 'static,
    accent: Signal<ThemeAccent>,
) -> impl IntoElement {
    when(
        move || error.get().is_some(),
        move || {
            let act_cb = on_action.clone();
            let dis_cb = on_dismiss.clone();
            view()
                .rounded(px(16.0))
                .border_curve(BorderCurve::Continuous)
                .bg(Palette::BLOCKED_SOFT)
                .border_1()
                .border_color(Palette::BLOCKED)
                .px_3()
                .py_2()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .role(AccessibilityRole::Alert)
                .child(
                    view().flex_1().min_w(px(0.0)).child(
                        text(move || error.get().unwrap_or_default())
                            .text_size(px(12.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(Palette::BLOCKED),
                    ),
                )
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .flex_shrink_0()
                        .child(action_button(
                            action_label,
                            action_label(),
                            false,
                            accent,
                            act_cb,
                        ))
                        .child(
                            button()
                                .accessibility_label(Some("Dismiss error".into()))
                                .on_press(dis_cb)
                                .cursor_pointer()
                                .w(px(28.0))
                                .h(px(28.0))
                                .rounded(px(10.0))
                                .border_curve(BorderCurve::Continuous)
                                .items_center()
                                .justify_center()
                                .hover(|s| s.bg(Palette::CARD_HOVER))
                                .child(glyph(crate::ui::icons::ICON_CLOSE, 13.0, Palette::BLOCKED)),
                        ),
                )
        },
    )
}

/// Consistent maximum content width across all desktop screens and top header.
pub const PAGE_MAX_WIDTH: f32 = 1040.0;

/// Breakpoint width (in logical points) at which AdShield transitions from FlClash's
/// mobile Floating NavigationDock to FlClash's Desktop / Tablet Left Sidebar.
pub const WIDE_LAYOUT_BREAKPOINT: f32 = 760.0;

/// Breakpoint width (in logical points) at which multi-column Bento grids activate,
/// ensuring intermediate `760–899pt` windows never starve side-by-side cards.
pub const BENTO_LAYOUT_BREAKPOINT: f32 = 900.0;

/// Returns `true` when the current NSH surface is wide enough for FlClash's desktop/tablet
/// sidebar shell (macOS, Windows, Linux, iPad, Android tablets, Web).
#[must_use]
pub fn is_wide_layout() -> bool {
    window().width.0 >= WIDE_LAYOUT_BREAKPOINT
}

/// Returns `true` when the current NSH surface has enough width (`>= 900pt`) for 2-column
/// Bento dashboard and settings grids without column starvation.
#[must_use]
pub fn is_bento_layout() -> bool {
    window().width.0 >= BENTO_LAYOUT_BREAKPOINT
}

/// Formats byte counts cleanly (`0 B`, `14.2 KiB`, `2.4 MiB`).
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

/// Formats integer counts compactly (`0`, `148`, `12.4k`).
#[must_use]
pub fn format_count(count: usize) -> String {
    format_count_u64(count as u64)
}

/// Formats `u64` counters compactly (`0`, `148`, `12.4k`).
#[must_use]
pub fn format_count_u64(count: u64) -> String {
    if count >= 10_000 {
        format!("{:.1}k", count as f64 / 1000.0)
    } else {
        count.to_string()
    }
}
