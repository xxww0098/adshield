//! Crisp authored vector SVG icon set and FlClash-inspired expressive shapes
//! (10-lobe scalloped hero toggle badge, 8-lobe shield medallion, organic wave accents).

use nsh_core::{element::ImageSrc, prelude::*};

/// Renders an inline SVG markup string via NSH's `data:image/svg+xml` data URI.
pub fn svg_inline(markup: &'static str) -> Svg {
    svg(ImageSrc::svg_markup(markup))
}

/// Renders a monochrome 24x24 vector icon inheriting its color from `tint`.
pub fn glyph(markup: &'static str, size: f32, tint: impl IntoReactive<AdaptiveColor>) -> Svg {
    svg(ImageSrc::svg_markup(markup))
        .w(px(size))
        .h(px(size))
        .text_color(tint)
}

/// Renders a reactive monochrome vector icon (switches SVG markup dynamically, e.g. Pause/Play).
pub fn glyph_reactive(
    markup: impl Fn() -> &'static str + 'static,
    size: f32,
    tint: impl IntoReactive<AdaptiveColor>,
) -> Svg {
    svg(move || ImageSrc::svg_markup(markup()))
        .w(px(size))
        .h(px(size))
        .text_color(tint)
}

/// FlClash's signature 10-lobe scalloped organic cookie badge (`viewBox="0 0 80 80"`).
pub const SCALLOP_10_BG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 80 80"><path fill="currentColor" d="M78.30 40.00 L77.36 42.94 L75.06 45.55 L72.59 47.83 L71.10 50.10 L70.97 52.83 L71.63 56.12 L71.96 59.58 L70.99 62.51 L68.50 64.34 L65.10 65.10 L61.77 65.49 L59.22 66.45 L57.51 68.58 L56.12 71.63 L54.34 74.63 L51.84 76.43 L48.75 76.44 L45.55 75.06 L42.63 73.42 L40.00 72.70 L37.37 73.42 L34.45 75.06 L31.25 76.44 L28.16 76.43 L25.66 74.63 L23.88 71.63 L22.49 68.58 L20.78 66.45 L18.23 65.49 L14.90 65.10 L11.50 64.34 L9.01 62.51 L8.04 59.58 L8.37 56.12 L9.03 52.83 L8.90 50.10 L7.41 47.83 L4.94 45.55 L2.64 42.94 L1.70 40.00 L2.64 37.06 L4.94 34.45 L7.41 32.17 L8.90 29.90 L9.03 27.17 L8.37 23.88 L8.04 20.42 L9.01 17.49 L11.50 15.66 L14.90 14.90 L18.23 14.51 L20.78 13.55 L22.49 11.42 L23.88 8.37 L25.66 5.37 L28.16 3.57 L31.25 3.56 L34.45 4.94 L37.37 6.58 L40.00 7.30 L42.63 6.58 L45.55 4.94 L48.75 3.56 L51.84 3.57 L54.34 5.37 L56.12 8.37 L57.51 11.42 L59.22 13.55 L61.77 14.51 L65.10 14.90 L68.50 15.66 L70.99 17.49 L71.96 20.42 L71.63 23.88 L70.97 27.17 L71.10 29.90 L72.59 32.17 L75.06 34.45 L77.36 37.06 Z"/></svg>"##;

/// FlClash's smaller 8-lobe scalloped medallion (`viewBox="0 0 48 48"`) for VPN / OS emblems.
pub const SCALLOP_8_BG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><path fill="currentColor" d="M46.30 24.00 L45.67 26.13 L44.11 28.00 L42.40 29.58 L41.28 31.16 L40.96 33.06 L41.05 35.39 L40.83 37.81 L39.77 39.77 L37.81 40.83 L35.39 41.05 L33.06 40.96 L31.16 41.28 L29.58 42.40 L28.00 44.11 L26.13 45.67 L24.00 46.30 L21.87 45.67 L20.00 44.11 L18.42 42.40 L16.84 41.28 L14.94 40.96 L12.61 41.05 L10.19 40.83 L8.23 39.77 L7.17 37.81 L6.95 35.39 L7.04 33.06 L6.72 31.16 L5.60 29.58 L3.89 28.00 L2.33 26.13 L1.70 24.00 L2.33 21.87 L3.89 20.00 L5.60 18.42 L6.72 16.84 L7.04 14.94 L6.95 12.61 L7.17 10.19 L8.23 8.23 L10.19 7.17 L12.61 6.95 L14.94 7.04 L16.84 6.72 L18.42 5.60 L20.00 3.89 L21.87 2.33 L24.00 1.70 L26.13 2.33 L28.00 3.89 L29.58 5.60 L31.16 6.72 L33.06 7.04 L35.39 6.95 L37.81 7.17 L39.77 8.23 L40.83 10.19 L41.05 12.61 L40.96 14.94 L41.28 16.84 L42.40 18.42 L44.11 20.00 L45.67 21.87 Z"/></svg>"##;

/// FlClash smooth organic wave curve for the left metric sub-card (Blocked requests).
pub const WAVE_CURVE_SOFT: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 160 40" preserveAspectRatio="none"><path fill="currentColor" fill-opacity="0.14" d="M0 32 C22 18, 42 14, 62 24 C84 35, 108 12, 132 18 C146 21, 154 24, 160 20 L160 40 L0 40 Z"/><path fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" d="M0 32 C22 18, 42 14, 62 24 C84 35, 108 12, 132 18 C146 21, 154 24, 160 20"/></svg>"##;

/// FlClash smooth organic wave curve for the right metric sub-card (Saved data / throughput).
pub const WAVE_CURVE_PRIMARY: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 160 40" preserveAspectRatio="none"><path fill="currentColor" fill-opacity="0.18" d="M0 28 C20 26, 36 33, 56 26 C80 18, 98 8, 124 16 C140 21, 150 18, 160 12 L160 40 L0 40 Z"/><path fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" d="M0 28 C20 26, 36 33, 56 26 C80 18, 98 8, 124 16 C140 21, 150 18, 160 12"/></svg>"##;

/// Navigation: Dashboard 4-tile rounded grid (outlined).
pub const NAV_DASHBOARD: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="3.5" width="7" height="7" rx="2"/><rect x="13.5" y="3.5" width="7" height="7" rx="2"/><rect x="3.5" y="13.5" width="7" height="7" rx="2"/><rect x="13.5" y="13.5" width="7" height="7" rx="2"/></svg>"##;

/// Navigation: Dashboard 4-tile rounded grid (filled active state).
pub const NAV_DASHBOARD_FILLED: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor"><rect x="3" y="3" width="7.8" height="7.8" rx="2.4"/><rect x="13.2" y="3" width="7.8" height="7.8" rx="2.4"/><rect x="3" y="13.2" width="7.8" height="7.8" rx="2.4"/><rect x="13.2" y="13.2" width="7.8" height="7.8" rx="2.4"/></svg>"##;

/// Navigation: Filter lists / profiles document stack.
pub const NAV_FILTERS: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M14 3.5H7a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8.5z"/><path d="M14 3.5v5h5"/><path d="M9 13h6"/><path d="M9 16.5h4"/></svg>"##;

/// Navigation: Filter lists filled active state.
pub const NAV_FILTERS_FILLED: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor"><path d="M13.5 3H7a2.5 2.5 0 0 0-2.5 2.5v13A2.5 2.5 0 0 0 7 21h10a2.5 2.5 0 0 0 2.5-2.5V9h-4.5A1.5 1.5 0 0 1 13.5 7.5V3Zm1.5.4V7.5h4.1L15 3.4Z"/></svg>"##;

/// Navigation: Activity / live DNS queries waveform.
pub const NAV_ACTIVITY: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M7.5 12.5h2l1.5-3.5 2 6 1.5-2.5h2"/></svg>"##;

/// Navigation: Activity filled active state.
pub const NAV_ACTIVITY_FILLED: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="9.5" fill="currentColor"/><path d="M7.5 12.5h2l1.5-3.5 2 6 1.5-2.5h2" stroke="#FFFFFF" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>"##;

/// Navigation: Settings / Tools briefcase (matching FlClash's Tools icon).
pub const NAV_SETTINGS: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="7" width="17" height="12.5" rx="2.8"/><path d="M9 7V5.5A1.5 1.5 0 0 1 10.5 4h3A1.5 1.5 0 0 1 15 5.5V7"/><path d="M3.5 12.2h17"/><path d="M10.5 12.2v1.8h3v-1.8"/></svg>"##;

/// Navigation: Settings / Tools filled active state.
pub const NAV_SETTINGS_FILLED: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor"><path d="M10 3.5A2 2 0 0 0 8 5.5V7H6a3 3 0 0 0-3 3v7.5a3 3 0 0 0 3 3h12a3 3 0 0 0 3-3V10a3 3 0 0 0-3-3h-2V5.5a2 2 0 0 0-2-2h-4Zm0 2h4V7h-4V5.5Z"/></svg>"##;

/// Bold rounded Pause bars (`||`) for FlClash's scalloped toggle button when Active.
pub const PAUSE_SOLID: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor"><rect x="6.5" y="5" width="4" height="14" rx="1.8"/><rect x="13.5" y="5" width="4" height="14" rx="1.8"/></svg>"##;

/// Bold rounded Play triangle (`▶`) for FlClash's scalloped toggle button when Paused.
pub const PLAY_SOLID: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor"><path d="M7.8 5.3c0-1.15 1.25-1.86 2.24-1.28l9.18 5.42a1.48 1.48 0 0 1 0 2.56l-9.18 5.42c-.99.58-2.24-.13-2.24-1.28V5.3z"/></svg>"##;

/// Status pulse ring icon (matching FlClash's `Status` card header glyph).
pub const ICON_PULSE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M7 12h2.2l1.6-3.4 2.2 6.8 1.6-3.4H17"/></svg>"##;

/// Speedometer / gauge icon (matching FlClash's `Network speed` header glyph).
pub const ICON_GAUGE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 12l4-3.2"/><circle cx="12" cy="12" r="1.4" fill="currentColor"/></svg>"##;

/// Branch / routing icon (matching FlClash's `Outbound mode` header glyph).
pub const ICON_BRANCH: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20v-7"/><path d="M12 13L7 8"/><path d="M12 13l5-5"/><path d="M7 11V8h3"/><path d="M17 11V8h-3"/></svg>"##;

/// Shield check icon (matching FlClash's `VPN` / `Service status` shield).
pub const ICON_SHIELD: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7.5 3v5.4c0 4.6-3.1 8.5-7.5 9.6-4.4-1.1-7.5-5-7.5-9.6V6L12 3z"/><path d="M9 12.2l2 2 4-4.2"/></svg>"##;

/// Bespoke AdShield Prism A-Shield brand emblem (`24x24`, inherits active Material You accent).
pub const BRAND_SHIELD: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor"><path fill-rule="evenodd" d="M12 2.2c1.6 0 4.8 1 7.6 2.3.7.3 1.1 1 1.1 1.7v4.7c0 4.9-3.6 8.5-7.9 10.3-.5.2-1.1.2-1.6 0C6.9 19.4 3.3 15.8 3.3 10.9V6.2c0-.7.4-1.4 1.1-1.7C7.2 3.2 10.4 2.2 12 2.2Zm-.7 4.0-4.6 9.5c-.2.5.1 1 .7 1h9.2c.6 0 .9-.5.7-1l-4.6-9.5c-.3-.6-1.1-.6-1.4 0Z"/><path d="M11.74 12.6c.12-.23.4-.23.52 0l1.26 2.35c.15.28-.03.62-.35.68-.41.07-.8.2-1.17.39-.37-.19-.76-.32-1.17-.39-.32-.06-.5-.4-.35-.68l1.26-2.35Z"/></svg>"##;

/// System tray active state icon (monochrome template SVG for macOS menu bar, Windows & Linux tray).
pub const TRAY_SHIELD_ACTIVE: &str = BRAND_SHIELD;

/// System tray paused state icon (outlined AdShield A-Shield with diagonal pause slash).
pub const TRAY_SHIELD_PAUSED: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2.7c1.5 0 4.5 1 7.1 2.2.6.3 1 .9 1 1.6v4.4c0 4.5-3.3 7.9-7.3 9.6-.5.2-1.1.2-1.6 0-4-1.7-7.3-5.1-7.3-9.6V6.5c0-.7.4-1.3 1-1.6C7.5 3.7 10.5 2.7 12 2.7Z"/><path d="M8.6 15.3 12 8.1l3.4 7.2"/><path d="M4.2 19.8 19.8 4.2" stroke-width="1.8"/></svg>"##;

/// Rule list / Null IP icon for Block Mode segment 1.
pub const ICON_RULE_LIST: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="16" height="16" rx="3"/><path d="M8.5 9h7"/><path d="M8.5 12h7"/><path d="M8.5 15h4.5"/></svg>"##;

/// Globe icon for DNS / NXDOMAIN / Upstream.
pub const ICON_GLOBE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3.5 12h17"/><path d="M12 3a13.5 13.5 0 0 1 0 18"/><path d="M12 3a13.5 13.5 0 0 0 0 18"/></svg>"##;

/// Target / Refused icon for Block Mode segment 3.
pub const ICON_TARGET: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="3"/><path d="M12 3.5v2"/><path d="M12 18.5v2"/><path d="M3.5 12h2"/><path d="M18.5 12h2"/></svg>"##;

/// Upward arrow for Blocked counter tile.
pub const ICON_ARROW_UP: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 19V5"/><path d="M6.5 10.5L12 5l5.5 5.5"/></svg>"##;

/// Downward arrow for Data Saved counter tile.
pub const ICON_ARROW_DOWN: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 5v14"/><path d="M6.5 13.5L12 19l5.5-5.5"/></svg>"##;

/// Search magnifier icon.
pub const ICON_SEARCH: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.8-3.8"/></svg>"##;

/// Refresh arrows icon.
pub const ICON_REFRESH: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 11a8 8 0 0 0-14.4-4.8L4 8"/><path d="M4 4v4h4"/><path d="M4 13a8 8 0 0 0 14.4 4.8L20 16"/><path d="M20 20v-4h-4"/></svg>"##;

/// Copy clipboard icon.
pub const ICON_COPY: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="11" height="11" rx="2.4"/><path d="M5 15H4.5A1.5 1.5 0 0 1 3 13.5v-9A1.5 1.5 0 0 1 4.5 3h9A1.5 1.5 0 0 1 15 4.5V5"/></svg>"##;

/// CPU / Memory chip icon (matching FlClash's `Memory info` card header).
pub const ICON_CHIP: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4"/></svg>"##;

/// Lock / Encrypted DNS icon.
pub const ICON_LOCK: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="11" width="14" height="9" rx="2.5"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>"##;

/// Checkmark icon.
pub const ICON_CHECK: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>"##;

/// Palette / Theme swatch icon.
pub const ICON_PALETTE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3a9 9 0 1 0 0 18h1.5a2.5 2.5 0 0 0 0-5H13a1.5 1.5 0 0 1 0-3h2.5A5.5 5.5 0 0 0 21 7.5C21 5 17 3 12 3z"/><circle cx="7.5" cy="10.5" r="1" fill="currentColor"/><circle cx="10.5" cy="7.5" r="1" fill="currentColor"/><circle cx="15" cy="7.5" r="1" fill="currentColor"/></svg>"##;

/// Sun icon for Light mode.
pub const ICON_SUN: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2.5 12h2M19.5 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>"##;

/// Moon icon for Dark mode.
pub const ICON_MOON: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M20.2 14.4A8.5 8.5 0 0 1 9.6 3.8a8.5 8.5 0 1 0 10.6 10.6z"/></svg>"##;

/// Smartphone / System icon.
pub const ICON_DEVICE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="6.5" y="3" width="11" height="18" rx="2.5"/><path d="M10.5 17.5h3"/></svg>"##;

/// Sliders / Custom rules icon.
pub const ICON_SLIDERS: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h16M4 17h16"/><circle cx="9" cy="7" r="2.2" fill="currentColor"/><circle cx="15" cy="17" r="2.2" fill="currentColor"/></svg>"##;

/// Split-tunnel / Apps grid icon.
pub const ICON_APPS: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="6.5" height="6.5" rx="1.8"/><rect x="13.5" y="4" width="6.5" height="6.5" rx="1.8"/><rect x="4" y="13.5" width="6.5" height="6.5" rx="1.8"/><path d="M16.75 13.5v6.5M13.5 16.75h6.5"/></svg>"##;

/// Close / dismiss cross icon.
pub const ICON_CLOSE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M6.5 6.5l11 11"/><path d="M17.5 6.5l-11 11"/></svg>"##;

/// Notification bell icon.
pub const ICON_BELL: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M18 8.5a6 6 0 1 0-12 0c0 6.5-2.5 8-2.5 8h17s-2.5-1.5-2.5-8"/><path d="M13.8 20a2 2 0 0 1-3.6 0"/></svg>"##;

/// Alert / warning triangle icon for notification severity badges.
pub const ICON_ALERT: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4L3.5 19h17L12 4z"/><path d="M12 10v4"/><circle cx="12" cy="17" r="0.9" fill="currentColor"/></svg>"##;

/// Spinner ring arc for in-progress toasts.
pub const ICON_SPINNER: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><circle cx="12" cy="12" r="8.5" stroke-opacity="0.22"/><path d="M12 3.5a8.5 8.5 0 0 1 8.5 8.5"/></svg>"##;

/// Downward chevron for collapsed disclosure drawers.
pub const ICON_CHEVRON_DOWN: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M6.5 9.5L12 15l5.5-5.5"/></svg>"##;

/// Upward chevron for expanded disclosure drawers.
pub const ICON_CHEVRON_UP: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M6.5 14.5L12 9l5.5 5.5"/></svg>"##;
