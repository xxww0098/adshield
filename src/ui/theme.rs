//! Adaptive Material You + Apple-refined design system for AdShield.
//!
//! Features warm/cool tonal surface elevation (page -> card -> tone -> inset),
//! continuous squircle corners (`BorderCurve::Continuous`), dynamic Material You
//! accent seeds (`ThemeAccent`), connected segmented button controls,
//! and custom-styled pill switches and inputs.

use std::{cell::RefCell, rc::Rc, time::Duration};

use nsh_base::{button, input, switch, theme};
use nsh_core::{BoxShadow, Color, Hsla, element::Spawned, prelude::*};

use crate::{
    state::ThemeAccent,
    ui::{
        icons::{
            ICON_CHECK, ICON_CHEVRON_DOWN, ICON_COPY, SCALLOP_8_BG, glyph, glyph_reactive,
            svg_inline,
        },
        motion::{
            DURATION_FEEDBACK_MS, DURATION_STATE_MS, animate_disclosure_layout, chevron_rotate,
            reveal_modal_on_mount, reveal_on_mount, sync_spin_animation,
        },
    },
};

/// Documented 4pt-base spacing scale establishing deliberate tight/generous cadence.
pub struct Space;

impl Space {
    /// Sibling control and grouped list-row rhythm: `8pt`.
    pub const ITEM: f32 = 8.0;
    /// Inner card separation between distinct blocks: `12pt`.
    pub const CARD: f32 = 12.0;
    /// Generous separation between top-level cards and sections: `16pt`.
    pub const SECTION: f32 = 16.0;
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

/// System monospace font family token for wire rules, CLI commands, exports, and stamps.
pub const FONT_MONO: &str = "monospace";

/// Comfortable maximum prose measure (~60–72ch) inside full-width desktop cards.
pub const PROSE_MAX_WIDTH: f32 = 640.0;

/// Documented typography scale (`px`) across all AdShield screens.
pub struct Type;

impl Type {
    /// Micro badge / protocol tag (`10pt`).
    pub const MICRO: f32 = 10.0;
    /// Caption, hint, metadata (`11pt`).
    pub const CAPTION: f32 = 11.0;
    /// Secondary label, badge, chip (`12pt`).
    pub const LABEL: f32 = 12.0;
    /// Body copy, pill button label, & row value (`13pt`).
    pub const BODY: f32 = 13.0;
    /// Card header & row title (`14pt`).
    pub const SUBHEAD: f32 = 14.0;
    /// Section card title (`15pt`).
    pub const CARD_TITLE: f32 = 15.0;
    /// Modal title (`16pt`).
    pub const MODAL_TITLE: f32 = 16.0;
    /// Sidebar brand wordmark (`17pt`).
    pub const BRAND: f32 = 17.0;
    /// Hero protection headline (`19pt`).
    pub const HERO: f32 = 19.0;
    /// Primary numeric metric readout (`22pt`).
    pub const METRIC: f32 = 22.0;
    /// Screen top header title (`26pt`).
    pub const PAGE_TITLE: f32 = 26.0;
}

/// Paired line-height scale (`px`) tuned for mixed Latin and CJK legibility.
pub struct Leading;

impl Leading {
    /// Caption, hint, and metadata leading (`16pt` for `11pt` text).
    pub const CAPTION: f32 = 16.0;
    /// Monospace code / export preview leading (`17pt` for `11pt` text).
    pub const MONO: f32 = 17.0;
    /// Secondary label and description leading (`18pt` for `12pt` text).
    pub const LABEL: f32 = 18.0;
    /// Body copy and modal intro leading (`20pt` for `13pt` text).
    pub const BODY: f32 = 20.0;
    /// Card header and row title leading (`20pt` for `14pt` text).
    pub const SUBHEAD: f32 = 20.0;
    /// Section and modal title leading (`22pt` for `15–16pt` text).
    pub const TITLE: f32 = 22.0;
    /// Hero protection headline leading (`24pt` for `19pt` text).
    pub const HERO: f32 = 24.0;
    /// Primary metric readout leading (`26pt` for `22pt` text).
    pub const METRIC: f32 = 26.0;
    /// Screen top header title leading (`32pt` for `26pt` text).
    pub const PAGE_TITLE: f32 = 32.0;
}

/// Subtle letter-spacing adjustments (`px`) for micro badges and display headings.
pub struct Tracking;

impl Tracking {
    /// Slight opening for tiny uppercase/protocol tags (`+0.25pt`).
    pub const MICRO: f32 = 0.25;
    /// Subtle tightening for `15–16pt` section and modal titles (`-0.15pt`).
    pub const HEADING: f32 = -0.15;
    /// Optical tightening for `17–19pt` brand and hero headlines (`-0.25pt`).
    pub const HERO: f32 = -0.25;
    /// Tight numeric display tracking for `22pt` metrics (`-0.35pt`).
    pub const METRIC: f32 = -0.35;
    /// Display tracking for `26pt` page titles (`-0.45pt`).
    pub const PAGE_TITLE: f32 = -0.45;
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
    /// Recessed track for compact segmented mode controls (`#E6EAF1` light, `#1A1715` dark).
    pub const SEGMENT_TRACK: AdaptiveColor = AdaptiveColor::rgb(0xE6EAF1, 0x1A1715);
    /// Lifted neutral thumb inside segmented controls (`#FFFFFF` light, `#2A2622` dark).
    pub const SEGMENT_THUMB: AdaptiveColor = AdaptiveColor::rgb(0xFFFFFF, 0x2A2622);
    /// Subtle hairline border / divider.
    pub const BORDER: AdaptiveColor = AdaptiveColor::rgb(0xE6EAF2, 0x2E2924);
    /// Crisp hairline border for recessed tone tiles & controls.
    pub const TONE_BORDER: AdaptiveColor = AdaptiveColor::rgb(0xDFE5F0, 0x36302B);
    /// Ultra-faint card edge so dark-mode cards keep crisp geometry without harsh outlines.
    pub const CARD_RING: AdaptiveColor = AdaptiveColor::rgb(0xE6EAF2, 0x2C2722);
    /// Subtle overhead specular edge along top of elevated cards & floating capsules.
    pub const CARD_TOP_EDGE: AdaptiveColor = AdaptiveColor::rgb(0xFFFFFF, 0x3A342E);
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

/// Resolves an [`AdaptiveColor`] into [`Hsla`] scaled by `alpha_scale` (`0.0..=1.0`)
/// for native `CanvasView` strokes, fills, and gradients.
#[must_use]
pub fn canvas_color(adaptive: AdaptiveColor, alpha_scale: f32) -> Hsla {
    let mut resolved = color(adaptive);
    resolved.a = (resolved.a * alpha_scale).clamp(0.0, 1.0);
    resolved
}

/// Multi-layer diffuse shadow for floating top-center toast.
#[must_use]
pub fn toast_shadows() -> [BoxShadow; 2] {
    toast_shadows_themed(false)
}

/// Theme-aware diffuse shadow for floating top-center toast with dark-mode top rim edge.
#[must_use]
pub fn toast_shadows_themed(is_dark: bool) -> [BoxShadow; 2] {
    if is_dark {
        [
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(14.0),
                blur: px(32.0),
                spread: px(0.0),
                color: Color::from(rgba(0x0000005E)),
                inset: false,
            },
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(1.0),
                blur: px(0.0),
                spread: px(0.0),
                color: Color::from(rgba(0xFFFFFF12)),
                inset: true,
            },
        ]
    } else {
        [
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(14.0),
                blur: px(32.0),
                spread: px(0.0),
                color: Color::from(rgba(0x11182716)),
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
}

/// Calibrated multi-layer elevation for primary content cards.
#[must_use]
pub fn card_shadows(is_dark: bool) -> [BoxShadow; 2] {
    if is_dark {
        [
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(4.0),
                blur: px(16.0),
                spread: px(0.0),
                color: Color::from(rgba(0x00000048)),
                inset: false,
            },
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(1.0),
                blur: px(0.0),
                spread: px(0.0),
                color: Color::from(rgba(0xFFFFFF0F)),
                inset: true,
            },
        ]
    } else {
        [
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(1.0),
                blur: px(3.0),
                spread: px(0.0),
                color: Color::from(rgba(0x1118270A)),
                inset: false,
            },
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(6.0),
                blur: px(20.0),
                spread: px(-2.0),
                color: Color::from(rgba(0x1118270D)),
                inset: false,
            },
        ]
    }
}

/// Slightly richer diffuse elevation for the Hero Status card.
#[must_use]
pub fn hero_shadows(is_dark: bool) -> [BoxShadow; 2] {
    if is_dark {
        [
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(8.0),
                blur: px(24.0),
                spread: px(0.0),
                color: Color::from(rgba(0x0000005A)),
                inset: false,
            },
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(1.0),
                blur: px(0.0),
                spread: px(0.0),
                color: Color::from(rgba(0xFFFFFF14)),
                inset: true,
            },
        ]
    } else {
        [
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(2.0),
                blur: px(6.0),
                spread: px(0.0),
                color: Color::from(rgba(0x1118270D)),
                inset: false,
            },
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(12.0),
                blur: px(28.0),
                spread: px(-4.0),
                color: Color::from(rgba(0x11182714)),
                inset: false,
            },
        ]
    }
}

/// Airy floating shadow for the compact mobile NavigationDock capsule.
#[must_use]
pub fn dock_shadows(is_dark: bool) -> [BoxShadow; 2] {
    if is_dark {
        [
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(10.0),
                blur: px(26.0),
                spread: px(0.0),
                color: Color::from(rgba(0x00000066)),
                inset: false,
            },
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(1.0),
                blur: px(0.0),
                spread: px(0.0),
                color: Color::from(rgba(0xFFFFFF12)),
                inset: true,
            },
        ]
    } else {
        [
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(2.0),
                blur: px(6.0),
                spread: px(0.0),
                color: Color::from(rgba(0x1118270D)),
                inset: false,
            },
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(10.0),
                blur: px(26.0),
                spread: px(-2.0),
                color: Color::from(rgba(0x11182717)),
                inset: false,
            },
        ]
    }
}

/// Delicate elevation for compact floating chrome (theme toggle, active sidebar card, subtab shell).
#[must_use]
pub fn control_shadows(is_dark: bool) -> [BoxShadow; 2] {
    if is_dark {
        [
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(2.0),
                blur: px(8.0),
                spread: px(0.0),
                color: Color::from(rgba(0x00000038)),
                inset: false,
            },
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(1.0),
                blur: px(0.0),
                spread: px(0.0),
                color: Color::from(rgba(0xFFFFFF0D)),
                inset: true,
            },
        ]
    } else {
        [
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(1.0),
                blur: px(3.0),
                spread: px(0.0),
                color: Color::from(rgba(0x1118270A)),
                inset: false,
            },
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(3.0),
                blur: px(10.0),
                spread: px(-1.0),
                color: Color::from(rgba(0x1118270D)),
                inset: false,
            },
        ]
    }
}

/// Deep crisp elevation for centered modal dialogs.
#[must_use]
pub fn modal_shadows(is_dark: bool) -> [BoxShadow; 2] {
    if is_dark {
        [
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(20.0),
                blur: px(48.0),
                spread: px(0.0),
                color: Color::from(rgba(0x00000080)),
                inset: false,
            },
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(1.0),
                blur: px(0.0),
                spread: px(0.0),
                color: Color::from(rgba(0xFFFFFF18)),
                inset: true,
            },
        ]
    } else {
        [
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(4.0),
                blur: px(12.0),
                spread: px(0.0),
                color: Color::from(rgba(0x11182714)),
                inset: false,
            },
            BoxShadow {
                offset_x: px(0.0),
                offset_y: px(20.0),
                blur: px(44.0),
                spread: px(-4.0),
                color: Color::from(rgba(0x1118271F)),
                inset: false,
            },
        ]
    }
}

/// Accent-tinted ambient glow + subtle top specular bevel for primary pill buttons.
#[must_use]
pub fn primary_button_shadows(accent: ThemeAccent, is_dark: bool) -> [BoxShadow; 2] {
    let tok = accent.tokens();
    let glow_alpha = if is_dark { 0.28 } else { 0.24 };
    let top_spec = if is_dark {
        Color::from(rgba(0xFFFFFF29))
    } else {
        Color::from(rgba(0xFFFFFF38))
    };
    [
        BoxShadow {
            offset_x: px(0.0),
            offset_y: px(4.0),
            blur: px(12.0),
            spread: px(-1.0),
            color: Color::from(canvas_color(tok.primary, glow_alpha)),
            inset: false,
        },
        BoxShadow {
            offset_x: px(0.0),
            offset_y: px(1.0),
            blur: px(0.0),
            spread: px(0.0),
            color: top_spec,
            inset: true,
        },
    ]
}

/// Resolved Material You accent role tokens for a [`ThemeAccent`].
#[derive(Debug, Clone, Copy)]
pub struct AccentTokens {
    /// Primary interactive accent (scalloped hero toggle, active segmented pills, active dock icon).
    pub primary: AdaptiveColor,
    /// Deeper gradient bottom stop paired with `primary` on active capsules & primary buttons.
    pub primary_deep: AdaptiveColor,
    /// High-contrast ink painted on top of `primary`.
    pub on_primary: AdaptiveColor,
    /// Soft tinted container wash (active dock halo, hero right-side wave backdrop, active list tile).
    pub soft: AdaptiveColor,
    /// Gentle accent-tinted hairline border for tonal controls & highlighted cards.
    pub soft_border: AdaptiveColor,
    /// Secondary softened curve stroke color (left sparkline series).
    pub series_muted: AdaptiveColor,
    /// Preview swatch color shown in Settings color picker.
    pub swatch: AdaptiveColor,
    /// Luminous highlight stop for the hero Aurora halo ring and radial flux ticks.
    pub aurora_glow: AdaptiveColor,
    /// Complementary harmonic stop for the multi-tone conic Aurora halo ring.
    pub aurora_aux: AdaptiveColor,
}

impl ThemeAccent {
    /// Returns the Material You tonal tokens for this accent seed.
    #[must_use]
    pub const fn tokens(self) -> AccentTokens {
        match self {
            // Adaptive pairing: Cobalt Azure in Light, Warm Tangerine in Dark.
            Self::Adaptive => AccentTokens {
                primary: AdaptiveColor::rgb(0x0A7AFF, 0xF99D3B),
                primary_deep: AdaptiveColor::rgb(0x0060DF, 0xE07B1A),
                on_primary: AdaptiveColor::rgb(0xFFFFFF, 0x1F1306),
                soft: AdaptiveColor::rgb(0xE6F1FF, 0x33271A),
                soft_border: AdaptiveColor::rgb(0xBFD9FF, 0x59422A),
                series_muted: AdaptiveColor::rgb(0x7AB8FF, 0x996B3D),
                swatch: AdaptiveColor::rgb(0x0A7AFF, 0xF99D3B),
                aurora_glow: AdaptiveColor::rgb(0x38BDF8, 0xFDE68A),
                aurora_aux: AdaptiveColor::rgb(0x6366F1, 0xF43F5E),
            },
            Self::Blue => AccentTokens {
                primary: AdaptiveColor::rgb(0x0A7AFF, 0x4EA1FF),
                primary_deep: AdaptiveColor::rgb(0x0060DF, 0x2D7FE0),
                on_primary: AdaptiveColor::rgb(0xFFFFFF, 0x081B33),
                soft: AdaptiveColor::rgb(0xE6F1FF, 0x172A40),
                soft_border: AdaptiveColor::rgb(0xBFD9FF, 0x25456B),
                series_muted: AdaptiveColor::rgb(0x7AB8FF, 0x3A6EA6),
                swatch: AdaptiveColor::rgb(0x0A7AFF, 0x4EA1FF),
                aurora_glow: AdaptiveColor::rgb(0x38BDF8, 0x93C5FD),
                aurora_aux: AdaptiveColor::rgb(0x4F46E5, 0x38BDF8),
            },
            Self::Amber => AccentTokens {
                primary: AdaptiveColor::rgb(0xEA7B12, 0xF99D3B),
                primary_deep: AdaptiveColor::rgb(0xC96206, 0xDF7A1B),
                on_primary: AdaptiveColor::rgb(0xFFFFFF, 0x1F1306),
                soft: AdaptiveColor::rgb(0xFFF1E2, 0x33271A),
                soft_border: AdaptiveColor::rgb(0xFAD6B0, 0x59422A),
                series_muted: AdaptiveColor::rgb(0xF5B576, 0x996B3D),
                swatch: AdaptiveColor::rgb(0xEA7B12, 0xF99D3B),
                aurora_glow: AdaptiveColor::rgb(0xFBBF24, 0xFDE68A),
                aurora_aux: AdaptiveColor::rgb(0xEF4444, 0xFB7185),
            },
            Self::Emerald => AccentTokens {
                primary: AdaptiveColor::rgb(0x059669, 0x34D399),
                primary_deep: AdaptiveColor::rgb(0x047857, 0x16B37C),
                on_primary: AdaptiveColor::rgb(0xFFFFFF, 0x052E1C),
                soft: AdaptiveColor::rgb(0xE6FAF2, 0x143326),
                soft_border: AdaptiveColor::rgb(0xB5EBDA, 0x1F523D),
                series_muted: AdaptiveColor::rgb(0x6EE7B7, 0x2E8A68),
                swatch: AdaptiveColor::rgb(0x059669, 0x34D399),
                aurora_glow: AdaptiveColor::rgb(0x34D399, 0xA7F3D0),
                aurora_aux: AdaptiveColor::rgb(0x0EA5E9, 0x2DD4BF),
            },
            Self::Violet => AccentTokens {
                primary: AdaptiveColor::rgb(0x6D4AFF, 0xA78BFA),
                primary_deep: AdaptiveColor::rgb(0x5534E8, 0x8767E8),
                on_primary: AdaptiveColor::rgb(0xFFFFFF, 0x1A0F3D),
                soft: AdaptiveColor::rgb(0xEFEAFF, 0x271F3D),
                soft_border: AdaptiveColor::rgb(0xD4C7FF, 0x42356B),
                series_muted: AdaptiveColor::rgb(0xB39DFF, 0x6E5B9E),
                swatch: AdaptiveColor::rgb(0x6D4AFF, 0xA78BFA),
                aurora_glow: AdaptiveColor::rgb(0xA78BFA, 0xDDD6FE),
                aurora_aux: AdaptiveColor::rgb(0xEC4899, 0xF472B6),
            },
        }
    }
}

/// Primary elevated card (`24px` continuous squircle corners, calibrated diffuse elevation, top specular edge).
pub fn card() -> View {
    view()
        .rounded(px(Radius::CARD))
        .border_curve(BorderCurve::Continuous)
        .bg(Palette::CARD)
        .border_1()
        .border_color(Palette::CARD_RING)
        .border_t_color(Palette::CARD_TOP_EDGE)
        .style_with(|s| s.shadow(card_shadows(dark())))
        .p_4()
}

/// Recessed inner block tile (`SurfaceLevel.block`, `16px` continuous corners, crisp hairline border).
pub fn tone_tile() -> View {
    view()
        .rounded(px(Radius::TILE))
        .border_curve(BorderCurve::Continuous)
        .bg(Palette::TONE)
        .border_1()
        .border_color(Palette::TONE_BORDER)
        .p_3()
}

/// Subtle 1px horizontal divider inside cards.
pub fn divider() -> View {
    view().h(px(1.0)).w_full().bg(Palette::BORDER)
}

/// Card header with a crisp `28×28` icon squircle badge and clean sentence-case title.
pub fn card_header(
    icon_svg: &'static str,
    title: impl IntoReactive<SharedString>,
) -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .gap_2()
        .child(
            view()
                .w(px(28.0))
                .h(px(28.0))
                .rounded(px(Radius::MICRO))
                .border_curve(BorderCurve::Continuous)
                .bg(Palette::TONE)
                .border_1()
                .border_color(Palette::TONE_BORDER)
                .items_center()
                .justify_center()
                .flex_shrink_0()
                .child(glyph(icon_svg, 15.0, Palette::TEXT_SECONDARY)),
        )
        .child(
            text(title)
                .text_size(px(Type::CARD_TITLE))
                .line_height(px(Leading::TITLE))
                .letter_spacing(px(Tracking::HEADING))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(Palette::TEXT_PRIMARY),
        )
}

/// Accent-tinted card header with a `28×28` tonal icon squircle for primary/featured cards.
pub fn card_header_accent(
    icon_svg: &'static str,
    title: impl IntoReactive<SharedString>,
    accent: Signal<ThemeAccent>,
) -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .gap_2()
        .child(
            view()
                .w(px(28.0))
                .h(px(28.0))
                .rounded(px(Radius::MICRO))
                .border_curve(BorderCurve::Continuous)
                .bg(move || accent.get().tokens().soft)
                .border_1()
                .border_color(move || accent.get().tokens().soft_border)
                .items_center()
                .justify_center()
                .flex_shrink_0()
                .transition_colors()
                .duration(DURATION_STATE_MS)
                .child(glyph(icon_svg, 15.0, move || accent.get().tokens().primary)),
        )
        .child(
            text(title)
                .text_size(px(Type::CARD_TITLE))
                .line_height(px(Leading::TITLE))
                .letter_spacing(px(Tracking::HEADING))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(Palette::TEXT_PRIMARY),
        )
}

/// Orienting 8-lobe scalloped emblem (`48×48`) for primary first-use empty states.
pub fn empty_state_emblem(icon_svg: &'static str, accent: Signal<ThemeAccent>) -> View {
    view()
        .relative()
        .w(px(48.0))
        .h(px(48.0))
        .items_center()
        .justify_center()
        .child(
            svg_inline(SCALLOP_8_BG)
                .absolute()
                .w(px(48.0))
                .h(px(48.0))
                .text_color(move || accent.get().tokens().soft),
        )
        .child(glyph(icon_svg, 20.0, move || accent.get().tokens().primary))
}

/// Muted squircle icon tile (`44×44`, `16pt` continuous curve) for secondary/filtered empty states.
pub fn empty_state_muted_tile(icon_svg: &'static str) -> View {
    view()
        .w(px(44.0))
        .h(px(44.0))
        .rounded(px(Radius::TILE))
        .border_curve(BorderCurve::Continuous)
        .bg(Palette::TONE)
        .border_1()
        .border_color(Palette::TONE_BORDER)
        .items_center()
        .justify_center()
        .child(glyph(icon_svg, 20.0, Palette::TEXT_SECONDARY))
}

/// Disables NSH scroll viewport culling on Android for bounded page/modal scroll bodies
/// so bottom cards always mount immediately and scrolling to the bottom never exposes an
/// unmounted blank void (including in Mac.apk where `View.setOnScrollChangeListener` is a no-op).
pub fn eager_android_scroll_body(v: View) -> View {
    #[cfg(target_os = "android")]
    {
        let unit = animated_value(1.0);
        v.bind_scale(&unit)
    }
    #[cfg(not(target_os = "android"))]
    {
        v
    }
}

/// Centered max-width scrollable page body with responsive gutters and generous section rhythm.
pub fn page_scroll_body(max_width: f32, content: impl IntoElement) -> impl IntoElement {
    eager_android_scroll_body(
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
                    px(10.0)
                } else if is_wide_layout() {
                    px(20.0)
                } else {
                    px(12.0)
                }
            })
            .child(
                view()
                    .w_full()
                    .max_w(px(max_width))
                    .gap(px(Space::SECTION))
                    .child(content),
            ),
    )
}

/// Clean Settings / screen group heading sitting directly on the page canvas.
pub fn section_heading(title: impl IntoReactive<SharedString>) -> impl IntoElement {
    view().w_full().px_1().pt_3().child(
        text(title)
            .truncate()
            .text_size(px(Type::LABEL))
            .line_height(px(Leading::LABEL))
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
                .line_height(px(Leading::CAPTION))
                .font_weight(FontWeight::SEMIBOLD)
                .tabular_nums()
                .text_color(fg)
                .transition_colors()
                .duration(DURATION_STATE_MS),
        )
}

/// Visual tone tier for AdShield pill action buttons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionTone {
    /// Primary gradient accent CTA with subtle glow shadow.
    Primary,
    /// Soft accent-tinted secondary CTA (`accent.soft` fill + `accent.soft_border`).
    Tonal,
    /// Recessed neutral pill (`Palette::TONE`) for secondary actions sitting on `Palette::CARD`.
    Neutral,
    /// Elevated white/charcoal surface pill (`Palette::CARD`) for actions nested inside `tone_tile`.
    Surface,
    /// Subtle rose caution pill (`Palette::BLOCKED_SOFT`) for high-consequence destructive actions.
    Danger,
    /// Quiet compact pill (`Palette::TONE`) that shifts to rose tint on hover for row removal.
    QuietDanger,
}

/// Semantic one-tap domain override tone for query log rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SemanticTone {
    /// Soft emerald-teal Allow pill.
    Allow,
    /// Soft rose-crimson Block pill.
    Block,
}

#[allow(clippy::too_many_arguments)]
fn build_pill_button<I, B, T>(
    icon: Option<(I, B)>,
    title: impl IntoReactive<SharedString>,
    accessibility_label: impl Into<SharedString>,
    tone: T,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement
where
    I: Fn() -> &'static str + 'static,
    B: Fn() -> bool + Copy + 'static,
    T: Fn() -> ActionTone + Copy + 'static,
{
    let is_compact_quiet = untracked(|| matches!(tone(), ActionTone::QuietDanger));
    let mut btn = button()
        .accessibility_label(Some(accessibility_label.into()))
        .on_press(on_press)
        .cursor_pointer()
        .flex_shrink_0()
        .min_h(px(if is_compact_quiet { 34.0 } else { 36.0 }))
        .hit_slop(EdgeInsets::all(px(6.0)))
        .py(px(if is_compact_quiet { 6.0 } else { 8.0 }))
        .rounded_full()
        .border_1()
        .style_with(move |s| {
            let tok = accent.get().tokens();
            let is_dark = dark();
            match tone() {
                ActionTone::Primary => s
                    .bg(tok.primary)
                    .bg_linear_to_b()
                    .gradient_from(tok.primary)
                    .gradient_to(tok.primary_deep)
                    .border_color(AdaptiveColor::TRANSPARENT)
                    .shadow(primary_button_shadows(accent.get(), is_dark)),
                ActionTone::Tonal => s
                    .bg_gradient_none()
                    .bg(tok.soft)
                    .border_color(tok.soft_border)
                    .shadow_none(),
                ActionTone::Neutral | ActionTone::QuietDanger => s
                    .bg_gradient_none()
                    .bg(Palette::TONE)
                    .border_color(Palette::TONE_BORDER)
                    .shadow_none(),
                ActionTone::Surface => s
                    .bg_gradient_none()
                    .bg(Palette::CARD)
                    .border_color(Palette::BORDER)
                    .shadow_none(),
                ActionTone::Danger => s
                    .bg_gradient_none()
                    .bg(Palette::BLOCKED_SOFT)
                    .border_color(Palette::CARD_RING)
                    .shadow_none(),
            }
        })
        .items_center()
        .justify_center()
        .transition()
        .duration(DURATION_FEEDBACK_MS)
        .ease_bezier(0.16, 1.0, 0.3, 1.0)
        .hover(move |s| {
            s.style_with(move |s| match tone() {
                ActionTone::Primary | ActionTone::Tonal | ActionTone::Danger => s.opacity(0.90),
                ActionTone::Neutral => s.bg(Palette::TONE_HOVER),
                ActionTone::Surface => s.bg(Palette::CARD_HOVER),
                ActionTone::QuietDanger => {
                    s.bg(Palette::BLOCKED_SOFT).border_color(Palette::BLOCKED)
                }
            })
        })
        .active(|s| s.scale(0.95).opacity(0.84))
        .focus_visible(move |s| {
            s.ring(px(2.0))
                .ring_color(move || accent.get().tokens().primary)
                .ring_offset(px(2.0))
        });

    if let Some((icon_fn, busy)) = icon {
        btn = btn.busy(busy).flex_row().gap_1().px_3().child(
            glyph_reactive(icon_fn, 14.0, move || {
                let tok = accent.get().tokens();
                match tone() {
                    ActionTone::Primary => tok.on_primary,
                    ActionTone::Tonal => tok.primary,
                    ActionTone::Danger | ActionTone::QuietDanger => Palette::BLOCKED,
                    ActionTone::Neutral | ActionTone::Surface => Palette::TEXT_SECONDARY,
                }
            })
            .style_when(busy, |s| s.animation(sync_spin_animation())),
        );
    } else {
        btn = btn.px(px(if is_compact_quiet { 12.0 } else { 16.0 }));
    }

    btn.child(
        text(title)
            .text_size(px(if is_compact_quiet {
                Type::LABEL
            } else {
                Type::BODY
            }))
            .line_height(px(if is_compact_quiet {
                Leading::LABEL
            } else {
                Leading::BODY
            }))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(move || {
                let tok = accent.get().tokens();
                match tone() {
                    ActionTone::Primary => tok.on_primary,
                    ActionTone::Tonal => tok.primary,
                    ActionTone::Danger | ActionTone::QuietDanger => Palette::BLOCKED,
                    ActionTone::Neutral | ActionTone::Surface => Palette::TEXT_PRIMARY,
                }
            })
            .transition_colors()
            .duration(DURATION_FEEDBACK_MS),
    )
}

/// Pill action button (filled accent gradient primary or soft recessed secondary).
pub fn action_button(
    title: impl IntoReactive<SharedString>,
    accessibility_label: impl Into<SharedString>,
    primary: bool,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let tone = if primary {
        ActionTone::Primary
    } else {
        ActionTone::Neutral
    };
    build_pill_button::<fn() -> &'static str, fn() -> bool, _>(
        None,
        title,
        accessibility_label,
        move || tone,
        accent,
        on_press,
    )
}

/// Soft accent-tinted secondary pill button (`accent.soft` + `accent.soft_border`).
pub fn tonal_action_button(
    title: impl IntoReactive<SharedString>,
    accessibility_label: impl Into<SharedString>,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    build_pill_button::<fn() -> &'static str, fn() -> bool, _>(
        None,
        title,
        accessibility_label,
        || ActionTone::Tonal,
        accent,
        on_press,
    )
}

/// Soft accent-tinted pill button with a leading 14px vector icon.
pub fn tonal_icon_action_button(
    icon_svg: &'static str,
    title: impl IntoReactive<SharedString>,
    accessibility_label: impl Into<SharedString>,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    build_pill_button(
        Some((move || icon_svg, || false)),
        title,
        accessibility_label,
        || ActionTone::Tonal,
        accent,
        on_press,
    )
}

/// Elevated white/charcoal pill button (`Palette::CARD`) for actions nested inside `tone_tile`.
pub fn surface_action_button(
    title: impl IntoReactive<SharedString>,
    accessibility_label: impl Into<SharedString>,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    build_pill_button::<fn() -> &'static str, fn() -> bool, _>(
        None,
        title,
        accessibility_label,
        || ActionTone::Surface,
        accent,
        on_press,
    )
}

/// Elevated white/charcoal pill button with leading 14px vector icon for use inside `tone_tile`.
pub fn surface_icon_action_button(
    icon_svg: &'static str,
    title: impl IntoReactive<SharedString>,
    accessibility_label: impl Into<SharedString>,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    build_pill_button(
        Some((move || icon_svg, || false)),
        title,
        accessibility_label,
        || ActionTone::Surface,
        accent,
        on_press,
    )
}

/// Pill action button whose visual tone adapts reactively (e.g., active onboarding step vs waiting).
pub fn adaptive_action_button(
    title: impl IntoReactive<SharedString>,
    accessibility_label: impl Into<SharedString>,
    tone: impl Fn() -> ActionTone + Copy + 'static,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    build_pill_button::<fn() -> &'static str, fn() -> bool, _>(
        None,
        title,
        accessibility_label,
        tone,
        accent,
        on_press,
    )
}

/// Busy-capable icon pill action button whose visual tone adapts reactively.
pub fn adaptive_icon_action_button_busy(
    icon_svg: &'static str,
    title: impl IntoReactive<SharedString>,
    accessibility_label: impl Into<SharedString>,
    tone: impl Fn() -> ActionTone + Copy + 'static,
    busy: impl Fn() -> bool + Copy + 'static,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    build_pill_button(
        Some((move || icon_svg, busy)),
        title,
        accessibility_label,
        tone,
        accent,
        on_press,
    )
}

/// Subtle caution/destructive secondary pill button (e.g. Reset Defaults).
pub fn danger_action_button(
    title: impl IntoReactive<SharedString>,
    accessibility_label: impl Into<SharedString>,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    build_pill_button::<fn() -> &'static str, fn() -> bool, _>(
        None,
        title,
        accessibility_label,
        || ActionTone::Danger,
        accent,
        on_press,
    )
}

/// Quiet compact destructive pill (`Palette::TONE` resting, `BLOCKED_SOFT` hover) for row removal.
pub fn quiet_danger_button(
    title: impl IntoReactive<SharedString>,
    accessibility_label: impl Into<SharedString>,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    build_pill_button::<fn() -> &'static str, fn() -> bool, _>(
        None,
        title,
        accessibility_label,
        || ActionTone::QuietDanger,
        accent,
        on_press,
    )
}

/// Compact icon-only quiet destructive squircle (`40×40`, `14pt` continuous corners) for
/// clearing a whole panel (`Palette::TONE` resting, rose wash on hover, always-rose glyph) so a
/// destructive action can sit in a control row without a full-width label pill.
pub fn quiet_danger_icon_button(
    icon_svg: &'static str,
    accessibility_label: impl Into<SharedString>,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    button()
        .accessibility_label(Some(accessibility_label.into()))
        .on_press(on_press)
        .cursor_pointer()
        .flex_shrink_0()
        .w(px(40.0))
        .h(px(40.0))
        .hit_slop(EdgeInsets::all(px(6.0)))
        .rounded(px(Radius::INPUT))
        .border_curve(BorderCurve::Continuous)
        .border_1()
        .bg(Palette::TONE)
        .border_color(Palette::TONE_BORDER)
        .items_center()
        .justify_center()
        .transition()
        .duration(DURATION_FEEDBACK_MS)
        .ease_bezier(0.16, 1.0, 0.3, 1.0)
        .hover(|s| s.bg(Palette::BLOCKED_SOFT).border_color(Palette::BLOCKED))
        .active(|s| s.scale(0.94).opacity(0.84))
        .focus_visible(move |s| {
            s.ring(px(2.0))
                .ring_color(move || accent.get().tokens().primary)
                .ring_offset(px(2.0))
        })
        .child(glyph(icon_svg, 16.0, Palette::BLOCKED))
}

/// Compact semantic pill button for one-tap domain Allow / Block actions.
pub fn semantic_pill_button(
    title: impl IntoReactive<SharedString>,
    accessibility_label: impl Into<SharedString>,
    tone: impl Fn() -> SemanticTone + Copy + 'static,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    button()
        .accessibility_label(Some(accessibility_label.into()))
        .on_press(on_press)
        .cursor_pointer()
        .flex_shrink_0()
        .min_h(px(34.0))
        .hit_slop(EdgeInsets::all(px(6.0)))
        .px_3()
        .py(px(6.0))
        .rounded_full()
        .bg(move || match tone() {
            SemanticTone::Allow => Palette::ALLOWED_SOFT,
            SemanticTone::Block => Palette::BLOCKED_SOFT,
        })
        .border_1()
        .border_color(Palette::CARD_RING)
        .items_center()
        .justify_center()
        .transition()
        .duration(DURATION_FEEDBACK_MS)
        .ease_bezier(0.16, 1.0, 0.3, 1.0)
        .hover(move |s| {
            s.border_color(move || match tone() {
                SemanticTone::Allow => Palette::ALLOWED,
                SemanticTone::Block => Palette::BLOCKED,
            })
            .opacity(0.92)
        })
        .active(|s| s.scale(0.95).opacity(0.82))
        .focus_visible(move |s| {
            s.ring(px(2.0))
                .ring_color(move || accent.get().tokens().primary)
                .ring_offset(px(1.5))
        })
        .child(
            text(title)
                .text_size(px(Type::LABEL))
                .line_height(px(Leading::LABEL))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || match tone() {
                    SemanticTone::Allow => Palette::ALLOWED,
                    SemanticTone::Block => Palette::BLOCKED,
                }),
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
    let tone = if primary {
        ActionTone::Primary
    } else {
        ActionTone::Neutral
    };
    build_pill_button(
        Some((move || icon_svg, busy)),
        title,
        accessibility_label,
        move || tone,
        accent,
        on_press,
    )
}

/// Copy pill button that briefly confirms in-place (`Copy -> Checkmark + Copied` for 1.4 s).
pub fn copy_action_button(
    title: impl Fn() -> SharedString + 'static,
    copied_title: impl Fn() -> SharedString + 'static,
    accessibility_label: impl Into<SharedString>,
    primary: bool,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let copied = signal(false);
    let timer_slot: Rc<RefCell<Option<Spawned<()>>>> = Rc::new(RefCell::new(None));
    let timer_for_cleanup = timer_slot.clone();
    cleanup(move || {
        if let Some(t) = timer_for_cleanup.borrow_mut().take() {
            t.cancel();
        }
    });

    let tone = if primary {
        ActionTone::Primary
    } else {
        ActionTone::Surface
    };
    build_pill_button(
        Some((
            move || if copied.get() { ICON_CHECK } else { ICON_COPY },
            || false,
        )),
        move || {
            if copied.get() {
                copied_title()
            } else {
                title()
            }
        },
        accessibility_label,
        move || tone,
        accent,
        move || {
            on_press();
            copied.set(true);
            if let Some(prev) = timer_slot.borrow_mut().take() {
                prev.cancel();
            }
            let clear_slot = timer_slot.clone();
            let handle = set_timeout(Duration::from_millis(1400), move || {
                let _ = clear_slot.borrow_mut().take();
                copied.set(false);
            });
            *timer_slot.borrow_mut() = Some(handle);
        },
    )
}

/// Baseline copy chip (`22pt` resting height) that confirms in place
/// (`Copy -> Checkmark + Copied` for 1.4 s). Unlike [`copy_action_button`] it is short enough to
/// share a row with a caption line, so the surrounding card keeps its single-line height instead
/// of growing by a full pill row.
pub fn inline_copy_chip(
    label: impl Fn() -> SharedString + 'static,
    copied_label: impl Fn() -> SharedString + 'static,
    accessibility_label: impl Into<SharedString>,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    let copied = signal(false);
    let timer_slot: Rc<RefCell<Option<Spawned<()>>>> = Rc::new(RefCell::new(None));
    let timer_for_cleanup = timer_slot.clone();
    cleanup(move || {
        if let Some(t) = timer_for_cleanup.borrow_mut().take() {
            t.cancel();
        }
    });
    let press_slot = timer_slot.clone();
    button()
        .accessibility_label(Some(accessibility_label.into()))
        .on_press(move || {
            on_press();
            copied.set(true);
            if let Some(prev) = press_slot.borrow_mut().take() {
                prev.cancel();
            }
            let clear_slot = press_slot.clone();
            let handle = set_timeout(Duration::from_millis(1400), move || {
                let _ = clear_slot.borrow_mut().take();
                copied.set(false);
            });
            *press_slot.borrow_mut() = Some(handle);
        })
        .cursor_pointer()
        .flex_shrink_0()
        .flex_row()
        .items_center()
        .gap_1()
        .min_h(px(20.0))
        .hit_slop(EdgeInsets::all(px(8.0)))
        .px_2()
        .py(px(1.0))
        .rounded(px(Radius::INPUT))
        .border_curve(BorderCurve::Continuous)
        .bg(Palette::TONE)
        .border_1()
        .border_color(Palette::TONE_BORDER)
        .transition()
        .duration(DURATION_FEEDBACK_MS)
        .ease_bezier(0.16, 1.0, 0.3, 1.0)
        .hover(|s| s.bg(Palette::TONE_HOVER).border_color(Palette::BORDER))
        .active(|s| s.scale(0.96).opacity(0.88))
        .focus_visible(move |s| {
            s.ring(px(2.0))
                .ring_color(move || accent.get().tokens().primary)
                .ring_offset(px(1.5))
        })
        .child(
            glyph_reactive(
                move || if copied.get() { ICON_CHECK } else { ICON_COPY },
                12.0,
                move || {
                    if copied.get() {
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
            text(move || {
                if copied.get() {
                    copied_label()
                } else {
                    label()
                }
            })
            .text_size(px(Type::CAPTION))
            .line_height(px(Leading::CAPTION))
            .font_weight(FontWeight::MEDIUM)
            .text_color(move || {
                if copied.get() {
                    accent.get().tokens().primary
                } else {
                    Palette::TEXT_SECONDARY
                }
            })
            .transition_colors()
            .duration(DURATION_FEEDBACK_MS),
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
        .hit_slop(EdgeInsets::all(px(6.0)))
        .flex_row()
        .items_center()
        .justify_center()
        .gap_1()
        .px_3()
        .py_2()
        .rounded_full()
        .border_1()
        .style_with(move |s| {
            let tok = accent.get().tokens();
            if selected() {
                s.bg(tok.primary)
                    .bg_linear_to_b()
                    .gradient_from(tok.primary)
                    .gradient_to(tok.primary_deep)
                    .border_color(AdaptiveColor::TRANSPARENT)
                    .shadow(primary_button_shadows(accent.get(), dark()))
            } else {
                s.bg_gradient_none()
                    .bg(Palette::TONE)
                    .border_color(Palette::TONE_BORDER)
                    .shadow_none()
            }
        })
        .transition()
        .duration(DURATION_FEEDBACK_MS)
        .ease_bezier(0.16, 1.0, 0.3, 1.0)
        .hover(move |s| {
            s.style_with(move |s| {
                if selected() {
                    s.opacity(0.92)
                } else {
                    s.bg(Palette::TONE_HOVER)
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
                .line_height(px(Leading::LABEL))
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
        .min_h(px(34.0))
        .hit_slop(EdgeInsets::all(px(7.0)))
        .px_3()
        .py_1()
        .rounded_full()
        .bg(Palette::TONE)
        .border_1()
        .border_color(Palette::TONE_BORDER)
        .transition()
        .duration(DURATION_FEEDBACK_MS)
        .ease_bezier(0.16, 1.0, 0.3, 1.0)
        .hover(|s| s.bg(Palette::TONE_HOVER).border_color(Palette::BORDER))
        .active(|s| s.scale(0.94).opacity(0.82))
        .focus_visible(|s| {
            s.ring(px(2.0))
                .ring_color(Palette::TEXT_SECONDARY)
                .ring_offset(px(1.5))
        })
        .child(
            text(label)
                .text_size(px(Type::CAPTION))
                .line_height(px(Leading::CAPTION))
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
        .hit_slop(EdgeInsets::all(px(4.0)))
        .py_2()
        .px(move || {
            if is_wide_layout() {
                px(8.0)
            } else if is_ultra_narrow() {
                px(4.0)
            } else {
                px(6.0)
            }
        })
        .border_curve(BorderCurve::Continuous)
        .rounded_tl(tl)
        .rounded_bl(bl)
        .rounded_tr(tr)
        .rounded_br(br)
        .border_1()
        .items_center()
        .justify_center()
        .gap_1()
        .style_with(move |s| {
            let tok = accent.get().tokens();
            if selected() {
                s.bg(tok.primary)
                    .bg_linear_to_b()
                    .gradient_from(tok.primary)
                    .gradient_to(tok.primary_deep)
                    .border_color(AdaptiveColor::TRANSPARENT)
                    .shadow(primary_button_shadows(accent.get(), dark()))
            } else {
                s.bg_gradient_none()
                    .bg(Palette::TONE)
                    .border_color(Palette::TONE_BORDER)
                    .shadow_none()
            }
        })
        // Native shape + color morph: inner joints smoothly expand 10px -> 22px into a capsule.
        .transition_all()
        .duration(180.0)
        .ease_bezier(0.16, 1.0, 0.3, 1.0)
        .hover(move |s| {
            s.style_with(move |s| {
                if selected() {
                    s.opacity(0.92)
                } else {
                    s.bg(Palette::TONE_HOVER)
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
                .text_size(px(Type::LABEL))
                .line_height(px(Leading::LABEL))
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
        .hit_slop(EdgeInsets::all(px(8.0)))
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
            "w-[22px] h-[22px] rounded-full bg-white shadow-sm translate-x-0 checked:translate-x-[20px] origin-left checked:origin-right active:scale-x-[1.16] transition-transform ease-spring-[580,40]"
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
                        .line_height(px(Leading::SUBHEAD))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(Palette::TEXT_PRIMARY),
                )
                .child(
                    text(subtitle)
                        .text_size(px(Type::CAPTION))
                        .line_height(px(Leading::CAPTION))
                        .text_pretty()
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

/// Compact single-line settings toggle row (title and right-aligned pill toggle switch).
pub fn toggle_row_compact(
    title: impl IntoReactive<SharedString>,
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
            view().flex_1().min_w(px(0.0)).child(
                text(title)
                    .text_size(px(Type::SUBHEAD))
                    .line_height(px(Leading::SUBHEAD))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(Palette::TEXT_PRIMARY),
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
    let (op, ty, sc) = reveal_modal_on_mount();
    let dialog = card()
        .w_full()
        .style_with(move |s| {
            let sa = safe_area();
            let win = window();
            let avail_w = (win.width.0 - sa.left.0 - sa.right.0 - 24.0).max(240.0);
            let avail_h = (win.height.0 - sa.top.0 - sa.bottom.0 - 24.0).max(220.0);
            let clamped_h = max_height.map_or(avail_h, |mh| mh.min(avail_h));
            s.max_w(px(max_width.min(avail_w)))
                .max_h(px(clamped_h))
                .shadow(modal_shadows(dark()))
        })
        .gap_3()
        .bind_opacity(&op)
        .bind_translate_y(&ty)
        .bind_scale(&sc)
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_3()
                .child(
                    view()
                        .w(px(36.0))
                        .h(px(36.0))
                        .rounded(px(Radius::CHIP))
                        .border_curve(BorderCurve::Continuous)
                        .bg(icon_bg)
                        .border_1()
                        .border_color(Palette::CARD_RING)
                        .items_center()
                        .justify_center()
                        .flex_shrink_0()
                        .child(glyph(icon_svg, 17.0, icon_fg)),
                )
                .child(
                    view().flex_1().min_w(px(0.0)).child(
                        text(title)
                            .text_size(px(Type::MODAL_TITLE))
                            .line_height(px(Leading::TITLE))
                            .letter_spacing(px(Tracking::HEADING))
                            .font_weight(FontWeight::BOLD)
                            .text_color(Palette::TEXT_PRIMARY),
                    ),
                ),
        )
        .child(body)
        .child(footer);

    view()
        .test_id(test_id)
        .absolute()
        .inset_0()
        .z_index(z_index)
        .bg(Palette::MODAL_SCRIM)
        .items_center()
        .justify_center()
        .pt_safe_area_plus(px(12.0))
        .pb_safe_area_plus(px(12.0))
        .pl_safe_area_plus(px(12.0))
        .pr_safe_area_plus(px(12.0))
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
        .border_color(Palette::TONE_BORDER)
        .bg(Palette::SURFACE_ALT)
        .transition_colors()
        .duration(DURATION_FEEDBACK_MS)
        .ease_bezier(0.16, 1.0, 0.3, 1.0)
        .focus(|s| {
            s.bg(Palette::CARD)
                .border_color(Palette::BORDER)
                .ring(px(2.0))
                .ring_color(Palette::BORDER)
        })
        .text_size(px(Type::BODY))
        .text_color(move || theme().foreground)
}

/// Responsive `text_input` + `action_button` row that sits inline on normal widths and wraps
/// cleanly on narrow screens (`< 180pt` remaining input width) instead of crushing the field.
pub fn input_action_row(input_el: Input, action_el: impl IntoElement) -> View {
    view()
        .flex_row()
        .flex_wrap()
        .items_center()
        .gap_2()
        .child(input_el.min_w(px(180.0)))
        .child(action_el)
}

/// Compact single-row disclosure button used for progressive disclosure of advanced tools & settings.
pub fn disclosure_button(
    icon_svg: &'static str,
    title: impl IntoReactive<SharedString>,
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
        .px_4()
        .py_3()
        .rounded(px(24.0))
        .border_curve(BorderCurve::Continuous)
        .bg(Palette::CARD)
        .border_1()
        .border_color(move || {
            if expanded.get() {
                accent.get().tokens().soft_border
            } else {
                Palette::CARD_RING
            }
        })
        .border_t_color(Palette::CARD_TOP_EDGE)
        .style_with(|s| s.shadow(card_shadows(dark())))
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
                        .rounded(px(Radius::ICON_TILE))
                        .border_curve(BorderCurve::Continuous)
                        .flex_shrink_0()
                        .bg(move || {
                            if expanded.get() {
                                accent.get().tokens().soft
                            } else {
                                Palette::TONE
                            }
                        })
                        .border_1()
                        .border_color(move || {
                            if expanded.get() {
                                accent.get().tokens().soft_border
                            } else {
                                Palette::TONE_BORDER
                            }
                        })
                        .transition_colors()
                        .duration(DURATION_STATE_MS)
                        .items_center()
                        .justify_center()
                        .child(glyph(icon_svg, 15.0, move || {
                            if expanded.get() {
                                accent.get().tokens().primary
                            } else {
                                Palette::TEXT_SECONDARY
                            }
                        })),
                )
                .child(
                    view().flex_1().min_w(px(0.0)).child(
                        text(title)
                            .truncate()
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
                .items_center()
                .gap_2()
                .flex_shrink_0()
                .child(when(
                    move || summary_badge().is_some(),
                    move || {
                        badge(
                            move || summary_badge().unwrap_or_default(),
                            move || {
                                if expanded.get() {
                                    accent.get().tokens().primary
                                } else {
                                    Palette::TEXT_SECONDARY
                                }
                            },
                            move || {
                                if expanded.get() {
                                    accent.get().tokens().soft
                                } else {
                                    Palette::TONE
                                }
                            },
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
                        .text_size(px(Type::LABEL))
                        .line_height(px(Leading::LABEL))
                        .font_weight(FontWeight::MEDIUM)
                        .text_pretty()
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
                            .text_size(px(Type::LABEL))
                            .line_height(px(Leading::LABEL))
                            .font_weight(FontWeight::MEDIUM)
                            .text_pretty()
                            .text_color(Palette::BLOCKED),
                    ),
                )
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .flex_shrink_0()
                        .child(surface_action_button(
                            action_label,
                            action_label(),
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

/// Breakpoint width (in logical points) below which phones are ultra-compact (320–379pt).
pub const ULTRA_NARROW_BREAKPOINT: f32 = 380.0;

/// Breakpoint height (in logical points) below which vertical chrome compacts (landscape phones).
pub const COMPACT_HEIGHT_BREAKPOINT: f32 = 520.0;

/// Breakpoint width (in logical points) at which AdShield transitions from the
/// mobile Floating NavigationDock to the Desktop / Tablet Left Sidebar.
pub const WIDE_LAYOUT_BREAKPOINT: f32 = 760.0;

/// Breakpoint width (in logical points) at which multi-column Bento grids activate,
/// ensuring intermediate `760–899pt` windows never starve side-by-side cards.
pub const BENTO_LAYOUT_BREAKPOINT: f32 = 900.0;

/// Returns `true` on ultra-narrow mobile screens (`< 380pt`, e.g., iPhone SE / compact Android).
#[must_use]
pub fn is_ultra_narrow() -> bool {
    window().width.0 < ULTRA_NARROW_BREAKPOINT
}

/// Returns `true` when vertical viewport height is tight (`< 520pt`, e.g., landscape phone).
#[must_use]
pub fn is_compact_height() -> bool {
    window().height.0 < COMPACT_HEIGHT_BREAKPOINT
}

/// Returns `true` when OS text scaling / Dynamic Type is enlarged (`>= 1.25x`).
#[must_use]
pub fn is_large_text() -> bool {
    font_scale() >= 1.25
}

/// Adaptive left sidebar width (`184pt` on compact-height landscape, `208pt` otherwise).
#[must_use]
pub fn sidebar_width() -> f32 {
    if is_compact_height() { 184.0 } else { 208.0 }
}

/// Adaptive horizontal page gutter (`12pt` ultra-narrow, `16pt` compact, `24pt` wide).
#[must_use]
pub fn gutter_px() -> f32 {
    if is_wide_layout() {
        24.0
    } else if is_ultra_narrow() {
        12.0
    } else {
        16.0
    }
}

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
    let (value, unit) = format_bytes_parts(bytes);
    format!("{value} {unit}")
}

/// Splits a formatted byte count into numeric value and unit (`("14.2", "KiB")`).
#[must_use]
pub fn format_bytes_parts(bytes: u64) -> (String, &'static str) {
    if bytes >= 1024 * 1024 {
        (format!("{:.1}", bytes as f64 / (1024.0 * 1024.0)), "MiB")
    } else if bytes >= 1024 {
        (format!("{:.1}", bytes as f64 / 1024.0), "KiB")
    } else {
        (bytes.to_string(), "B")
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
