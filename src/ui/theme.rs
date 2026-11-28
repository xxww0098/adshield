//! Adaptive Material You + Apple-refined design system for AdShield.
//!
//! Features warm/cool tonal surface elevation (page -> card -> tone -> inset),
//! continuous squircle corners (`BorderCurve::Continuous`), dynamic Material You
//! accent seeds (`ThemeAccent`), connected segmented button controls,
//! and custom-styled pill switches and inputs.

use std::rc::Rc;

use nsh_base::{button, input, switch, theme};
use nsh_core::{BoxShadow, Color, Hsla, prelude::*};

use crate::{
    state::ThemeAccent,
    ui::{
        icons::{ICON_CHEVRON_DOWN, glyph},
        motion::{
            DURATION_FEEDBACK_MS, DURATION_STATE_MS, animate_disclosure_layout, chevron_rotate,
            reveal_on_mount, sync_spin_animation,
        },
    },
};

/// Documented 4pt-base spacing scale establishing deliberate tight/generous cadence.
pub struct Space;

impl Space {
    /// Sibling control and grouped list-row rhythm: `8pt`.
    pub const ITEM: f32 = 8.0;
    /// Inner card separation between distinct blocks: `14pt`.
    pub const CARD: f32 = 14.0;
    /// Generous separation between top-level cards and sections: `20pt`.
    pub const SECTION: f32 = 20.0;
}

/// Documented continuous squircle corner radius tokens (`BorderCurve::Continuous`).
pub struct Radius;

impl Radius {
    /// Micro pill / small icon tile (`8pt`).
    pub const MICRO: f32 = 8.0;
    /// Compact inner icon badge (`10pt`).
    pub const CHIP: f32 = 10.0;
    /// Leading protocol / disclosure icon squircle (`11pt`).
    pub const ICON_TILE: f32 = 11.0;
    /// Compact row item / sidebar active indicator (`12pt`).
    pub const ROW: f32 = 12.0;
    /// Text input & inline banner (`14pt`).
    pub const INPUT: f32 = 14.0;
    /// Recessed inner tile & floating toast shell (`16pt`).
    pub const TILE: f32 = 16.0;
    /// Telemetry sub-card (`18pt`).
    pub const SUBCARD: f32 = 18.0;
    /// Floating NavigationDock active halo (`20pt`).
    pub const DOCK_HALO: f32 = 20.0;
    /// Outer end of connected segmented control (`22pt`).
    pub const SEGMENT_OUTER: f32 = 22.0;
    /// Primary elevated card (`24pt`).
    pub const CARD: f32 = 24.0;
    /// Floating mobile NavigationDock capsule (`28pt`).
    pub const DOCK: f32 = 28.0;
    /// Hero right-side organic accent bay (`40pt`).
    pub const HERO_BAY: f32 = 40.0;
}

/// Documented typography scale (`px`) across all AdShield screens.
pub struct Type;

impl Type {
    /// Micro badge / protocol tag (`10pt`).
    pub const MICRO: f32 = 10.0;
    /// Caption, hint, metadata (`11pt`).
    pub const CAPTION: f32 = 11.0;
    /// Secondary label, badge, chip (`12pt`).
    pub const LABEL: f32 = 12.0;
    /// Body copy & row value (`13pt`).
    pub const BODY: f32 = 13.0;
    /// Card header & row title (`14pt`).
    pub const SUBHEAD: f32 = 14.0;
    /// Section card title (`15pt`).
    pub const CARD_TITLE: f32 = 15.0;
    /// Modal title (`16pt`).
    pub const MODAL_TITLE: f32 = 16.0;
    /// Hero protection headline (`19pt`).
    pub const HERO: f32 = 19.0;
    /// Primary numeric metric readout (`22pt`).
    pub const METRIC: f32 = 22.0;
    /// Screen top header title (`26pt`).
    pub const PAGE_TITLE: f32 = 26.0;
}

/// Core neutral and semantic tokens for light (cool pearl) and
/// dark (warm obsidian) tonal surface hierarchy.
pub struct Palette;

impl Palette {
    /// Page ground (`SurfaceLevel.page`): airy cool pearl in light, deep espresso obsidian in dark.
    pub const CANVAS: AdaptiveColor = AdaptiveColor::rgb(0xF2F4F8, 0x12100E);
    /// Desktop / Tablet left navigation sidebar frosted neutral rail.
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

    /// Vibrant running pill (`• Running`) harmonized with ALLOWED_SOFT.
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
    /// Unchecked toggle switch track surface.
    pub const SWITCH_TRACK_OFF: AdaptiveColor = AdaptiveColor::rgb(0xCBD5E1, 0x44403B);
    /// High-contrast white ink on neutral/paused badges or controls.
    pub const ON_NEUTRAL: AdaptiveColor = AdaptiveColor::rgb(0xFFFFFF, 0xFFFFFF);
    /// Modal backdrop scrim overlay.
    pub const MODAL_SCRIM: AdaptiveColor = AdaptiveColor {
        light: Hsla {
            h: 0.0,
            s: 0.0,
            l: 0.0,
            a: 0.52,
        },
        dark: Hsla {
            h: 0.0,
            s: 0.0,
            l: 0.0,
            a: 0.72,
        },
    };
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
}

impl ThemeAccent {
    /// Returns the Material You tonal tokens for this accent seed.
    #[must_use]
    pub const fn tokens(self) -> AccentTokens {
        match self {
            // Adaptive pairing: Cobalt Azure in Light, Warm Tangerine in Dark.
            Self::Adaptive => AccentTokens {
                primary: AdaptiveColor::rgb(0x0A7AFF, 0xF99D3B),
                on_primary: AdaptiveColor::rgb(0xFFFFFF, 0x1F1306),
                soft: AdaptiveColor::rgb(0xE6F1FF, 0x33271A),
                series_muted: AdaptiveColor::rgb(0x7AB8FF, 0x996B3D),
                swatch: AdaptiveColor::rgb(0x0A7AFF, 0xF99D3B),
            },
            Self::Blue => AccentTokens {
                primary: AdaptiveColor::rgb(0x0A7AFF, 0x4EA1FF),
                on_primary: AdaptiveColor::rgb(0xFFFFFF, 0x081B33),
                soft: AdaptiveColor::rgb(0xE6F1FF, 0x172A40),
                series_muted: AdaptiveColor::rgb(0x7AB8FF, 0x3A6EA6),
                swatch: AdaptiveColor::rgb(0x0A7AFF, 0x4EA1FF),
            },
            Self::Amber => AccentTokens {
                primary: AdaptiveColor::rgb(0xEA7B12, 0xF99D3B),
                on_primary: AdaptiveColor::rgb(0xFFFFFF, 0x1F1306),
                soft: AdaptiveColor::rgb(0xFFF1E2, 0x33271A),
                series_muted: AdaptiveColor::rgb(0xF5B576, 0x996B3D),
                swatch: AdaptiveColor::rgb(0xEA7B12, 0xF99D3B),
            },
            Self::Emerald => AccentTokens {
                primary: AdaptiveColor::rgb(0x059669, 0x34D399),
                on_primary: AdaptiveColor::rgb(0xFFFFFF, 0x052E1C),
                soft: AdaptiveColor::rgb(0xE6FAF2, 0x143326),
                series_muted: AdaptiveColor::rgb(0x6EE7B7, 0x2E8A68),
                swatch: AdaptiveColor::rgb(0x059669, 0x34D399),
            },
            Self::Violet => AccentTokens {
                primary: AdaptiveColor::rgb(0x6D4AFF, 0xA78BFA),
                on_primary: AdaptiveColor::rgb(0xFFFFFF, 0x1A0F3D),
                soft: AdaptiveColor::rgb(0xEFEAFF, 0x271F3D),
                series_muted: AdaptiveColor::rgb(0xB39DFF, 0x6E5B9E),
                swatch: AdaptiveColor::rgb(0x6D4AFF, 0xA78BFA),
            },
        }
    }
}

/// Primary elevated card (`24px` continuous squircle corners, soft diffuse shadow, subtle edge).
pub fn card() -> View {
    view()
        .rounded(px(Radius::CARD))
        .border_curve(BorderCurve::Continuous)
        .bg(Palette::CARD)
        .border_1()
        .border_color(Palette::CARD_RING)
        .shadow_sm()
        .p_4()
}

/// Recessed inner block tile (`SurfaceLevel.block`, `16px` continuous corners).
pub fn tone_tile() -> View {
    view()
        .rounded(px(Radius::TILE))
        .border_curve(BorderCurve::Continuous)
        .bg(Palette::TONE)
        .p_3()
}

/// Subtle 1px horizontal divider inside cards.
pub fn divider() -> View {
    view().h(px(1.0)).w_full().bg(Palette::BORDER)
}

/// Card header with crisp 16px vector icon and clean sentence-case title (no all-caps kicker).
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
                .text_size(px(Type::SUBHEAD))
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
            .text_size(px(Type::LABEL))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(Palette::TEXT_SECONDARY),
    )
}

/// Compact pill status badge with soft rounded corners.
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
                .text_size(px(Type::CAPTION))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(fg)
                .transition_colors()
                .duration(DURATION_STATE_MS),
        )
}

#[allow(clippy::too_many_arguments)]
fn build_pill_button<B>(
    icon: Option<(&'static str, B)>,
    title: impl IntoReactive<SharedString>,
    accessibility_label: impl Into<SharedString>,
    primary: bool,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement
where
    B: Fn() -> bool + Copy + 'static,
{
    let has_icon = icon.is_some();
    let mut btn = button()
        .accessibility_label(Some(accessibility_label.into()))
        .on_press(on_press)
        .cursor_pointer()
        .flex_shrink_0()
        .min_h(px(36.0))
        .hit_slop(EdgeInsets::all(px(4.0)))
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
        .active(|s| s.scale(0.95).opacity(0.84))
        .focus_visible(move |s| {
            s.ring(px(2.0))
                .ring_color(move || accent.get().tokens().primary)
                .ring_offset(px(2.0))
        });

    if let Some((icon_svg, busy)) = icon {
        btn = btn
            .busy(busy)
            .flex_row()
            .gap_1()
            .px_3()
            .child(
                glyph(icon_svg, 14.0, move || {
                    if primary {
                        accent.get().tokens().on_primary
                    } else {
                        Palette::TEXT_SECONDARY
                    }
                })
                .style_when(busy, |s| s.animation(sync_spin_animation())),
            );
    } else {
        btn = btn.px_4();
    }

    let font_size = if has_icon { Type::LABEL } else { Type::BODY };
    btn.child(
        text(title)
            .text_size(px(font_size))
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

/// Pill action button (filled accent primary or soft recessed secondary).
pub fn action_button(
    title: impl IntoReactive<SharedString>,
    accessibility_label: impl Into<SharedString>,
    primary: bool,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    build_pill_button::<fn() -> bool>(None, title, accessibility_label, primary, accent, on_press)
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
        .active(|s| s.scale(0.95).opacity(0.80))
        .focus_visible(move |s| {
            s.ring(px(2.0))
                .ring_color(move || accent.get().tokens().primary)
                .ring_offset(px(2.0))
        })
        .child(
            text(title)
                .text_size(px(Type::BODY))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(Palette::BLOCKED),
        )
}

/// Pill action button with leading 14px vector icon.
pub fn icon_action_button(
    icon_svg: &'static str,
    title: impl IntoReactive<SharedString>,
    accessibility_label: impl Into<SharedString>,
    primary: bool,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    action_button_busy(
        icon_svg,
        title,
        accessibility_label,
        primary,
        || false,
        accent,
        on_press,
    )
}

/// Pill action button with leading 14px vector icon and reactive busy/spin state.
pub fn action_button_busy(
    icon_svg: &'static str,
    title: impl IntoReactive<SharedString>,
    accessibility_label: impl Into<SharedString>,
    primary: bool,
    busy: impl Fn() -> bool + Copy + 'static,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    build_pill_button(
        Some((icon_svg, busy)),
        title,
        accessibility_label,
        primary,
        accent,
        on_press,
    )
}

/// Selectable pill choice button (e.g., Language chips, GitHub mirror pills).
pub fn pill_choice_button(
    title: impl IntoReactive<SharedString>,
    accessibility_label: impl Into<SharedString>,
    selected: impl Fn() -> bool + Copy + 'static,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    button()
        .selected(selected)
        .accessibility_label(Some(accessibility_label.into()))
        .on_press(on_press)
        .cursor_pointer()
        .min_h(px(36.0))
        .hit_slop(EdgeInsets::all(px(4.0)))
        .flex_row()
        .items_center()
        .justify_center()
        .gap_1()
        .px_3()
        .py_2()
        .rounded_full()
        .bg(move || {
            if selected() {
                accent.get().tokens().primary
            } else {
                Palette::TONE
            }
        })
        .transition()
        .duration(DURATION_FEEDBACK_MS)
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
        .active(|s| s.scale(0.96).opacity(0.82))
        .focus_visible(move |s| {
            s.ring(px(2.0))
                .ring_color(move || accent.get().tokens().primary)
                .ring_offset(px(1.5))
        })
        .child(
            text(title)
                .text_size(px(Type::LABEL))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || {
                    if selected() {
                        accent.get().tokens().on_primary
                    } else {
                        Palette::TEXT_PRIMARY
                    }
                })
                .transition_colors()
                .duration(DURATION_FEEDBACK_MS),
        )
}

/// Compact neutral pill chip button (e.g., diagnostic quick-test chips, removable tag chips).
pub fn chip_button(
    label: impl IntoReactive<SharedString>,
    accessibility_label: impl Into<SharedString>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    button()
        .accessibility_label(Some(accessibility_label.into()))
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
            text(label)
                .text_size(px(Type::CAPTION))
                .font_weight(FontWeight::MEDIUM)
                .text_color(Palette::TEXT_SECONDARY),
        )
}

/// Segment position inside a connected segmented button group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentPos {
    First,
    Middle,
    Last,
}

/// Connected segmented button control: outer ends use `22px` continuous radius,
/// inner joints use `10px`, and the active segment morphs into a solid primary pill capsule.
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
        .duration(180.0)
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
        .active(|s| s.scale(0.96).opacity(0.86))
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

/// Accessible wide pill toggle switch (`48x28`) tinted with the active accent seed.
pub fn toggle_switch(
    checked: impl Fn() -> bool + 'static,
    accessibility_label: impl Into<SharedString>,
    accent: Signal<ThemeAccent>,
    on_change: impl Fn(bool) + 'static,
) -> impl IntoElement {
    let checked_fn = Rc::new(checked);
    let check_prop = checked_fn.clone();
    let track_check = checked_fn;

    switch()
        .checked(move || check_prop())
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
        .track_class(Some(
            "w-[48px] h-[28px] rounded-full p-[3px] justify-center transition-colors duration-200 ease-out"
                .into(),
        ))
        .track_style(move |s| {
            s.bg(move || {
                if track_check() {
                    accent.get().tokens().primary
                } else {
                    Palette::SWITCH_TRACK_OFF
                }
            })
        })
        .thumb_class(Some(
            "w-[22px] h-[22px] rounded-full bg-white shadow-xs translate-x-0 checked:translate-x-[20px] origin-left checked:origin-right active:scale-x-[1.16] transition-transform ease-spring-[580,40]"
                .into(),
        ))
}

/// Canonical settings toggle row (title, subtitle, and right-aligned pill toggle switch).
pub fn toggle_row(
    title: impl IntoReactive<SharedString>,
    subtitle: impl IntoReactive<SharedString>,
    checked: impl Fn() -> bool + 'static,
    accessibility_label: &'static str,
    accent: Signal<ThemeAccent>,
    on_change: impl Fn(bool) + 'static,
) -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_3()
        .child(
            view()
                .flex_1()
                .min_w(px(0.0))
                .gap_1()
                .child(
                    text(title)
                        .text_size(px(Type::SUBHEAD))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(Palette::TEXT_PRIMARY),
                )
                .child(
                    text(subtitle)
                        .text_size(px(Type::CAPTION))
                        .text_color(Palette::TEXT_MUTED),
                ),
        )
        .child(toggle_switch(
            checked,
            accessibility_label,
            accent,
            on_change,
        ))
}

/// Canonical centered modal dialog shell with scrim backdrop, icon header, body slot, and footer.
#[allow(clippy::too_many_arguments)]
pub fn modal_shell(
    test_id: &'static str,
    z_index: i32,
    max_width: f32,
    max_height: Option<f32>,
    icon_svg: &'static str,
    icon_fg: impl IntoReactive<AdaptiveColor>,
    icon_bg: impl IntoReactive<AdaptiveColor>,
    title: impl IntoReactive<SharedString>,
    body: impl IntoElement,
    footer: impl IntoElement,
) -> View {
    let (op, ty) = reveal_on_mount(10.0, 180.0);
    let mut dialog = card()
        .w_full()
        .max_w(px(max_width))
        .gap_3()
        .bind_opacity(&op)
        .bind_translate_y(&ty)
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    view()
                        .w(px(32.0))
                        .h(px(32.0))
                        .rounded(px(Radius::CHIP))
                        .border_curve(BorderCurve::Continuous)
                        .bg(icon_bg)
                        .items_center()
                        .justify_center()
                        .flex_shrink_0()
                        .child(glyph(icon_svg, 16.0, icon_fg)),
                )
                .child(
                    view().flex_1().min_w(px(0.0)).child(
                        text(title)
                            .text_size(px(Type::MODAL_TITLE))
                            .font_weight(FontWeight::BOLD)
                            .text_color(Palette::TEXT_PRIMARY),
                    ),
                ),
        )
        .child(body)
        .child(footer);

    if let Some(mh) = max_height {
        dialog = dialog.max_h(px(mh));
    }

    view()
        .test_id(test_id)
        .absolute()
        .inset_0()
        .z_index(z_index)
        .bg(Palette::MODAL_SCRIM)
        .items_center()
        .justify_center()
        .p_4()
        .pointer_events(PointerEvents::Auto)
        .child(dialog)
}

/// Recessed pill text input (`rounded(px(14.0))`, continuous curve, subtle focus/surface).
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
        .rounded(px(Radius::INPUT))
        .border_curve(BorderCurve::Continuous)
        .border_1()
        .border_color(AdaptiveColor::TRANSPARENT)
        .bg(Palette::SURFACE_ALT)
        .transition_colors()
        .duration(DURATION_FEEDBACK_MS)
        .ease_bezier(0.16, 1.0, 0.3, 1.0)
        .focus(|s| s.bg(Palette::CARD).border_color(Palette::BORDER))
        .text_size(px(Type::BODY))
        .text_color(move || theme().foreground)
}

/// Compact disclosure button used for progressive disclosure of advanced tools & settings.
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
    let chev_rot = chevron_rotate(expanded);

    button()
        .selected(move || expanded.get())
        .accessibility_label(Some(accessibility_label.into()))
        .on_press(move || {
            animate_disclosure_layout();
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
        .active(|s| s.scale(0.985).opacity(0.90))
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
                .child(
                    view()
                        .items_center()
                        .justify_center()
                        .bind_rotate(&chev_rot)
                        .child(glyph(ICON_CHEVRON_DOWN, 16.0, Palette::TEXT_MUTED)),
                ),
        )
}

/// Inline validation error shown immediately beneath an input field.
pub fn inline_field_error(error: Signal<Option<String>>) -> impl IntoElement {
    when(
        move || error.get().is_some(),
        move || {
            let (op, ty) = reveal_on_mount(4.0, 150.0);
            view()
                .flex_row()
                .items_center()
                .gap_1()
                .px_1()
                .role(AccessibilityRole::Alert)
                .bind_opacity(&op)
                .bind_translate_y(&ty)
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
            let (op, ty) = reveal_on_mount(6.0, 180.0);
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
                .bind_opacity(&op)
                .bind_translate_y(&ty)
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
                                .hit_slop(EdgeInsets::all(px(8.0)))
                                .rounded(px(10.0))
                                .border_curve(BorderCurve::Continuous)
                                .items_center()
                                .justify_center()
                                .transition()
                                .duration(DURATION_FEEDBACK_MS)
                                .ease_bezier(0.16, 1.0, 0.3, 1.0)
                                .hover(|s| s.bg(Palette::CARD_HOVER))
                                .active(|s| s.scale(0.92).opacity(0.80))
                                .child(glyph(crate::ui::icons::ICON_CLOSE, 13.0, Palette::BLOCKED)),
                        ),
                )
        },
    )
}

/// Consistent maximum content width across all desktop screens and top header.
pub const PAGE_MAX_WIDTH: f32 = 1040.0;

/// Breakpoint width (in logical points) at which AdShield transitions from the
/// mobile Floating NavigationDock to the Desktop / Tablet Left Sidebar.
pub const WIDE_LAYOUT_BREAKPOINT: f32 = 760.0;

/// Breakpoint width (in logical points) at which multi-column Bento grids activate,
/// ensuring intermediate `760–899pt` windows never starve side-by-side cards.
pub const BENTO_LAYOUT_BREAKPOINT: f32 = 900.0;

/// Returns `true` when the current NSH surface is wide enough for the desktop/tablet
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
    if count >= 10_000 {
        format!("{:.1}k", count as f64 / 1000.0)
    } else {
        count.to_string()
    }
}
