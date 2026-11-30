//! Settings tab: appearance & accent picker, multi-language selector, desktop integration,
//! encrypted upstream DNS selector, block mode, memory info bar + local DNS proxy, opt-in
//! GitHub subscription routing, Android split-tunnel bypass, iOS extension shortcuts,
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
    android_bypass_card, ios_integration_card, mobile_background_card, privacy_legal_card,
};

use crate::{
    state::{AppController, ThemeAccent, upstream_preset_by_id},
    ui::{
        icons::ICON_SLIDERS,
        motion::reveal_on_mount,
        theme::{
            Leading, PAGE_MAX_WIDTH, Palette, Space, Type, danger_action_button, disclosure_button,
            is_bento_layout, page_scroll_body, section_heading,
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
    let appearance_lang_ctrl = ctrl.clone();
    let dns_ctrl = ctrl.clone();
    let mirror_ctrl = ctrl.clone();
    let desktop_ctrl = ctrl.clone();
    let mobile_bg_ctrl = ctrl.clone();
    let ios_ctrl = ctrl.clone();
    let android_ctrl = ctrl.clone();
    let privacy_ctrl = ctrl;
    #[cfg(any(
        target_os = "macos",
        target_os = "windows",
        target_os = "linux",
        target_os = "android"
    ))]
    let updates_ctrl = privacy_ctrl.clone();

    let appearance_section = move |c: AppController| {
        view()
            .gap(px(Space::ITEM))
            .child(section_heading(move || {
                SharedString::from(language.get().resolve().settings_section_appearance())
            }))
            .child(appearance_and_language_card(c))
    };

    let device_section = move |desk: AppController,
                               mob_bg: AppController,
                               ios: AppController,
                               and: AppController| {
        when(
            move || has_device_section,
            move || {
                let d = desk.clone();
                let m = mob_bg.clone();
                let i = ios.clone();
                let a = and.clone();
                view()
                    .gap(px(Space::ITEM))
                    .child(section_heading(move || {
                        SharedString::from(language.get().resolve().settings_section_platform())
                    }))
                    .child(
                        view()
                            .gap(px(Space::CARD))
                            .child(when(is_desktop, move || {
                                desktop_integration_card(d.clone())
                            }))
                            .child(when(is_ios || is_android, move || {
                                mobile_background_card(m.clone())
                            }))
                            .child(when(is_ios, move || ios_integration_card(i.clone())))
                            .child(when(is_android, move || android_bypass_card(a.clone()))),
                    )
            },
        )
    };

    let privacy_section = move |c: AppController| {
        view()
            .gap(px(Space::ITEM))
            .child(section_heading(move || {
                SharedString::from(language.get().resolve().settings_section_privacy_legal())
            }))
            .child(privacy_legal_card(c))
    };

    let b_appearance = appearance_section;
    let b_device = device_section;
    let b_privacy = privacy_section;
    let b_appearance_ctrl = appearance_lang_ctrl.clone();
    let b_desktop_ctrl = desktop_ctrl.clone();
    let b_mobile_bg_ctrl = mobile_bg_ctrl.clone();
    let b_ios_ctrl = ios_ctrl.clone();
    let b_android_ctrl = android_ctrl.clone();
    let b_privacy_ctrl = privacy_ctrl.clone();
    let b_privacy_ctrl2 = privacy_ctrl.clone();

    scroll().flex_1().child(page_scroll_body(
        PAGE_MAX_WIDTH,
        view()
            .gap(px(Space::SECTION))
            // Compact / Intermediate (< 900pt): single column stack.
            .child(when(
                move || !is_bento_layout(),
                move || {
                    view()
                        .gap(px(Space::SECTION))
                        .child(appearance_section(appearance_lang_ctrl.clone()))
                        .child(device_section(
                            desktop_ctrl.clone(),
                            mobile_bg_ctrl.clone(),
                            ios_ctrl.clone(),
                            android_ctrl.clone(),
                        ))
                },
            ))
            // Tablet / Desktop Bento (>= 900pt): balanced 2-column top overview.
            .child(when(is_bento_layout, move || {
                let p_web = b_privacy_ctrl.clone();
                let d_ctrl = b_desktop_ctrl.clone();
                let m_ctrl = b_mobile_bg_ctrl.clone();
                let i_ctrl = b_ios_ctrl.clone();
                let a_ctrl = b_android_ctrl.clone();
                let dev_fn = b_device;
                view()
                    .flex_row()
                    .items_start()
                    .gap(px(Space::SECTION))
                    .child(
                        view()
                            .flex_1()
                            .min_w(px(0.0))
                            .child(b_appearance(b_appearance_ctrl.clone())),
                    )
                    .child(
                        view()
                            .flex_1()
                            .min_w(px(0.0))
                            .child(when(
                                move || has_device_section,
                                move || {
                                    dev_fn(
                                        d_ctrl.clone(),
                                        m_ctrl.clone(),
                                        i_ctrl.clone(),
                                        a_ctrl.clone(),
                                    )
                                },
                            ))
                            .child(when(
                                move || !has_device_section,
                                move || b_privacy(p_web.clone()),
                            )),
                    )
            }))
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
                            let dns_single = dns_ctrl.clone();
                            let mirror_single = mirror_ctrl.clone();
                            let dns_bento = dns_ctrl.clone();
                            let mirror_bento = mirror_ctrl.clone();
                            let adv_desk = dns_ctrl.clone();
                            let (op, ty) = reveal_on_mount(8.0, 200.0);
                            view()
                                .gap(px(Space::SECTION))
                                .bind_opacity(&op)
                                .bind_translate_y(&ty)
                                .child(when(
                                    move || !is_bento_layout(),
                                    move || {
                                        view()
                                            .gap(px(Space::SECTION))
                                            .child(upstream_dns_card(dns_single.clone()))
                                            .child(engine_options_card(dns_single.clone()))
                                            .child(memory_proxy_and_cache_card(dns_single.clone()))
                                            .child(github_acceleration_card(mirror_single.clone()))
                                    },
                                ))
                                .child(when(is_bento_layout, move || {
                                    view()
                                        .gap(px(Space::SECTION))
                                        .child(
                                            view()
                                                .flex_row()
                                                .items_stretch()
                                                .gap(px(Space::SECTION))
                                                .child(
                                                    upstream_dns_card(dns_bento.clone())
                                                        .flex_1()
                                                        .min_w(px(0.0)),
                                                )
                                                .child(
                                                    engine_options_card(dns_bento.clone())
                                                        .flex_1()
                                                        .min_w(px(0.0)),
                                                ),
                                        )
                                        .child(
                                            view()
                                                .flex_row()
                                                .items_stretch()
                                                .gap(px(Space::SECTION))
                                                .child(
                                                    memory_proxy_and_cache_card(dns_bento.clone())
                                                        .flex_1()
                                                        .min_w(px(0.0)),
                                                )
                                                .child(
                                                    github_acceleration_card(mirror_bento.clone())
                                                        .flex_1()
                                                        .min_w(px(0.0)),
                                                ),
                                        )
                                }))
                                .child(when(is_desktop, move || {
                                    desktop_advanced_protection_card(adv_desk.clone())
                                }))
                        },
                    )),
            )
            // Section 4: Privacy, In-Memory Logging, Local Data Erasure, Reset & Open-Source Licenses
            .child(when(
                move || !is_bento_layout() || has_device_section,
                move || b_privacy(b_privacy_ctrl2.clone()),
            ))
            .child({
                #[cfg(any(
                    target_os = "macos",
                    target_os = "windows",
                    target_os = "linux",
                    target_os = "android"
                ))]
                {
                    when(
                        move || is_desktop || is_android,
                        move || updates_card(updates_ctrl.clone()),
                    )
                }
                #[cfg(not(any(
                    target_os = "macos",
                    target_os = "windows",
                    target_os = "linux",
                    target_os = "android"
                )))]
                {
                    view()
                }
            }),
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
        .child(danger_action_button(
            button_label,
            accessibility_label,
            accent,
            on_press,
        ))
}
