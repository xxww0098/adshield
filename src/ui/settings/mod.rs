//! Settings tab: appearance & accent picker, multi-language selector, desktop integration,
//! encrypted upstream DNS selector, block mode, memory info bar + local DNS proxy, opt-in
//! GitHub subscription routing, Android split-tunnel bypass, iOS extension shortcuts,
//! privacy & open-source license controls, and reset controls.

mod desktop;
mod dns;
mod general;
mod mobile_privacy;

use nsh_core::prelude::*;

#[cfg(all(
    feature = "desktop-updater",
    not(any(target_os = "ios", target_os = "android", target_arch = "wasm32"))
))]
use general::updates_card;
use general::{appearance_and_theme_card, language_card, reset_card};
use desktop::{
    desktop_advanced_dns_and_apps_card, desktop_https_mitm_card, desktop_integration_card,
    desktop_stealth_antidpi_card,
};
use dns::{
    engine_options_card, github_acceleration_card, memory_proxy_and_cache_card, upstream_dns_card,
};
use mobile_privacy::{
    android_bypass_card, ios_integration_card, mobile_background_card, privacy_legal_card,
};

use crate::{
    state::{AppController, ThemeAccent, upstream_preset_by_id},
    ui::{
        icons::ICON_SLIDERS,
        motion::reveal_on_mount,
        theme::{
            PAGE_MAX_WIDTH, Palette, Space, Type, danger_action_button, disclosure_button,
            page_scroll_body, section_heading,
        },
    },
};

/// Renders the streamlined Settings screen: everyday appearance/language/device controls up front,
/// with power-user DNS, engine, proxy, and GitHub mirror controls tucked inside Advanced Settings.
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
    let language_ctrl = ctrl.clone();
    let dns_ctrl = ctrl.clone();
    let mirror_ctrl = ctrl.clone();
    let desktop_ctrl = ctrl.clone();
    let mobile_bg_ctrl = ctrl.clone();
    let ios_ctrl = ctrl.clone();
    let android_ctrl = ctrl.clone();
    let privacy_ctrl = ctrl.clone();
    #[cfg(all(
        feature = "desktop-updater",
        not(any(target_os = "ios", target_os = "android", target_arch = "wasm32"))
    ))]
    let updates_ctrl = ctrl.clone();

    scroll().flex_1().child(page_scroll_body(
        PAGE_MAX_WIDTH,
        view()
            .gap(px(Space::SECTION))
            // Section 1: Appearance & Language
            .child(
                view()
                    .gap(px(Space::ITEM))
                    .child(section_heading(move || {
                        SharedString::from(language.get().resolve().settings_section_appearance())
                    }))
                    .child(
                        view()
                            .gap(px(Space::SECTION))
                            .child(appearance_and_theme_card(appearance_ctrl))
                            .child(language_card(language_ctrl)),
                    ),
            )
            // Section 2: Current Device only (never clutters iOS/Desktop with Android controls or vice versa)
            .child(when(
                move || has_device_section,
                move || {
                    let desk = desktop_ctrl.clone();
                    let mob_bg = mobile_bg_ctrl.clone();
                    let ios = ios_ctrl.clone();
                    let and = android_ctrl.clone();
                    view()
                        .gap(px(Space::ITEM))
                        .child(section_heading(move || {
                            SharedString::from(language.get().resolve().settings_section_platform())
                        }))
                        .child(
                            view()
                                .gap(px(Space::SECTION))
                                .child(when(is_desktop, move || {
                                    desktop_integration_card(desk.clone())
                                }))
                                .child(when(is_ios || is_android, move || {
                                    mobile_background_card(mob_bg.clone())
                                }))
                                .child(when(is_ios, move || ios_integration_card(ios.clone())))
                                .child(when(is_android, move || android_bypass_card(and.clone()))),
                        )
                },
            ))
            // Section 3: Collapsible Advanced Settings (Upstream DNS, Engine Options, GitHub Mirror, Local Proxy)
            .child(
                view()
                    .gap(px(Space::ITEM))
                    .child(disclosure_button(
                        ICON_SLIDERS,
                        move || {
                            SharedString::from(language.get().resolve().advanced_settings_title())
                        },
                        move || {
                            SharedString::from(
                                language.get().resolve().advanced_settings_subtitle(),
                            )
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
                            let dns = dns_ctrl.clone();
                            let mirror = mirror_ctrl.clone();
                            let https_desk = dns_ctrl.clone();
                            let stealth_desk = dns_ctrl.clone();
                            let adv_dns_desk = dns_ctrl.clone();
                            let (op, ty) = reveal_on_mount(8.0, 200.0);
                            view()
                                .gap(px(Space::SECTION))
                                .bind_opacity(&op)
                                .bind_translate_y(&ty)
                                .child(upstream_dns_card(dns.clone()))
                                .child(engine_options_card(dns.clone()))
                                .child(memory_proxy_and_cache_card(dns))
                                .child(github_acceleration_card(mirror))
                                .child(when(is_desktop, move || {
                                    view()
                                        .gap(px(Space::SECTION))
                                        .child(desktop_https_mitm_card(https_desk.clone()))
                                        .child(desktop_stealth_antidpi_card(stealth_desk.clone()))
                                        .child(desktop_advanced_dns_and_apps_card(
                                            adv_dns_desk.clone(),
                                        ))
                                }))
                        },
                    )),
            )
            // Section 4: Privacy, In-Memory Logging, Local Data Erasure & Open-Source Licenses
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
            .child({
                #[cfg(all(
                    feature = "desktop-updater",
                    not(any(target_os = "ios", target_os = "android", target_arch = "wasm32"))
                ))]
                {
                    when(crate::state::has_packaged_updater, move || {
                        updates_card(updates_ctrl.clone())
                    })
                }
                #[cfg(not(all(
                    feature = "desktop-updater",
                    not(any(target_os = "ios", target_os = "android", target_arch = "wasm32"))
                )))]
                {
                    view()
                }
            })
            .child(reset_card(ctrl)),
    ))
}

/// Shared caution row with title, description, and right-aligned destructive action button.
pub(super) fn danger_action_row(
    title: impl IntoReactive<SharedString>,
    subtitle: impl IntoReactive<SharedString>,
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
            view()
                .flex_1()
                .min_w(px(180.0))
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
        .child(danger_action_button(
            button_label,
            accessibility_label,
            accent,
            on_press,
        ))
}
