//! Settings tab: appearance & accent picker, multi-language selector, desktop integration,
//! encrypted upstream DNS selector, block mode, memory info bar + local DNS proxy, opt-in
//! GitHub subscription routing, Android split-tunnel bypass,
//! privacy & open-source license controls, and reset controls.

mod desktop;
mod dns;
mod general;
mod mobile_privacy;

use nsh_core::prelude::*;

use desktop::{desktop_advanced_protection_card, desktop_integration_card};
use dns::{
    engine_options_card, github_acceleration_card, memory_proxy_and_cache_card, upstream_dns_card,
};
use general::appearance_and_language_card;
#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    target_os = "linux",
    target_os = "android"
))]
use general::updates_card;
use mobile_privacy::{
    android_bypass_card, mobile_background_card, mobile_vpn_mode_card, privacy_legal_card,
};

use crate::{
    state::{AppController, ThemeAccent, upstream_preset_by_id},
    ui::{
        icons::ICON_SLIDERS,
        motion::reveal_on_mount,
        theme::{
            Leading, PAGE_MAX_WIDTH, Palette, Space, Type, danger_action_button, disclosure_button,
            page_scroll_body, section_heading,
        },
    },
};

/// Renders the streamlined Settings screen as a single full-width column — one section, and one
/// card, per row at every window width — with everyday appearance/language/device controls up
/// front and power-user DNS, engine, proxy, and GitHub mirror controls inside Advanced Settings.
pub fn settings_screen(ctrl: AppController) -> impl IntoElement {
    let language = ctrl.language;
    let accent = ctrl.accent;
    let upstream_id = ctrl.upstream_id;
    let show_advanced = ctrl.show_advanced_settings;
    let is_desktop = ctrl.platform.is_desktop;
    let is_ios = ctrl.platform.os == nsh_core::platform::Os::Ios;
    let is_android = ctrl.platform.os == nsh_core::platform::Os::Android;
    let has_device_section = is_desktop || is_ios || is_android;
    let appearance_ctrl = ctrl.clone();
    let desktop_ctrl = ctrl.clone();
    let mobile_vpn_ctrl = ctrl.clone();
    let mobile_bg_ctrl = ctrl.clone();
    let android_ctrl = ctrl.clone();
    let dns_ctrl = ctrl.clone();
    let mirror_ctrl = ctrl.clone();
    #[cfg(any(
        target_os = "macos",
        target_os = "windows",
        target_os = "linux",
        target_os = "android"
    ))]
    let updates_ctrl = ctrl.clone();
    let privacy_ctrl = ctrl;

    scroll().flex_1().child(page_scroll_body(
        PAGE_MAX_WIDTH,
        view()
            .gap(px(Space::SECTION))
            // Section 1: Appearance, accent seed, and interface language.
            .child(
                view()
                    .gap(px(Space::ITEM))
                    .child(section_heading(move || {
                        SharedString::from(language.get().resolve().settings_section_appearance())
                    }))
                    .child(appearance_and_language_card(appearance_ctrl.clone())),
            )
            // Section 2: Platform integration cards, stacked one per row (no side-by-side pairing).
            .child(when(
                move || has_device_section,
                move || {
                    view()
                        .gap(px(Space::ITEM))
                        .child(section_heading(move || {
                            SharedString::from(language.get().resolve().settings_section_platform())
                        }))
                        .child(
                            view()
                                .gap(px(Space::CARD))
                                .child({
                                    let d = desktop_ctrl.clone();
                                    when(is_desktop, move || desktop_integration_card(d.clone()))
                                })
                                .child({
                                    let v = mobile_vpn_ctrl.clone();
                                    when(is_ios || is_android, move || {
                                        mobile_vpn_mode_card(v.clone())
                                    })
                                })
                                .child({
                                    let m = mobile_bg_ctrl.clone();
                                    when(is_ios || is_android, move || {
                                        mobile_background_card(m.clone())
                                    })
                                })
                                .child({
                                    let a = android_ctrl.clone();
                                    when(is_android, move || android_bypass_card(a.clone()))
                                }),
                        )
                },
            ))
            // Section 3: Collapsible Advanced Settings (Upstream DNS, Engine Options, GitHub Mirror, Local Proxy).
            .child(
                view()
                    .gap(px(Space::ITEM))
                    .child(disclosure_button(
                        ICON_SLIDERS,
                        move || {
                            SharedString::from(language.get().resolve().advanced_settings_title())
                        },
                        move || {
                            let id = upstream_id.get();
                            let name = upstream_preset_by_id(&id).map(|p| p.name)?;
                            Some(SharedString::from(name))
                        },
                        "Toggle Advanced Settings",
                        show_advanced,
                        accent,
                    ))
                    .child(when(
                        move || show_advanced.get(),
                        move || {
                            let (op, ty) = reveal_on_mount(8.0, 200.0);
                            view()
                                .gap(px(Space::SECTION))
                                .bind_opacity(&op)
                                .bind_translate_y(&ty)
                                .child(upstream_dns_card(dns_ctrl.clone()))
                                .child(engine_options_card(dns_ctrl.clone()))
                                .child(memory_proxy_and_cache_card(dns_ctrl.clone()))
                                .child(github_acceleration_card(mirror_ctrl.clone()))
                                .child({
                                    let d = dns_ctrl.clone();
                                    when(is_desktop, move || {
                                        desktop_advanced_protection_card(d.clone())
                                    })
                                })
                        },
                    )),
            )
            // Section 4: Privacy, In-Memory Logging, Local Data Erasure, Reset & Open-Source Licenses.
            .child(
                view()
                    .gap(px(Space::ITEM))
                    .child(section_heading(move || {
                        SharedString::from(
                            language.get().resolve().settings_section_privacy_legal(),
                        )
                    }))
                    .child(privacy_legal_card(privacy_ctrl)),
            )
            // Section 5: Packaged updater, kept as the last card on the page.
            .child({
                #[cfg(any(
                    target_os = "macos",
                    target_os = "windows",
                    target_os = "linux",
                    target_os = "android"
                ))]
                {
                    let u = updates_ctrl;
                    when(
                        move || is_desktop || is_android,
                        move || updates_card(u.clone()),
                    )
                }
                #[cfg(not(any(
                    target_os = "macos",
                    target_os = "windows",
                    target_os = "linux",
                    target_os = "android"
                )))]
                {
                    when(|| false, view)
                }
            }),
    ))
}

/// Shared caution row with concise single-line title and right-aligned destructive action button.
pub(super) fn danger_action_row(
    title: impl IntoReactive<SharedString>,
    button_label: impl IntoReactive<SharedString>,
    accessibility_label: &'static str,
    accent: Signal<ThemeAccent>,
    on_press: impl Fn() + 'static,
) -> View {
    view()
        .flex_row()
        .items_center()
        .justify_between()
        .flex_wrap()
        .gap_3()
        .child(
            view().flex_1().min_w(px(180.0)).child(
                text(title)
                    .text_size(px(Type::SUBHEAD))
                    .line_height(px(Leading::SUBHEAD))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(Palette::TEXT_PRIMARY),
            ),
        )
        .child(danger_action_button(
            button_label,
            accessibility_label,
            accent,
            on_press,
        ))
}
