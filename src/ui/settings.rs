//! Settings tab: appearance & accent picker, multi-language selector, desktop integration,
//! encrypted upstream DNS selector, block mode, memory info bar + local DNS proxy, opt-in
//! GitHub subscription routing, Android split-tunnel bypass, iOS extension shortcuts,
//! privacy & open-source license controls, and reset controls.

use adshield_dns::{BlockMode, UPSTREAM_PRESETS, upstream_preset_by_id};
use adshield_filter::GithubMirrorMode;
use nsh_base::button;
use nsh_core::{TransformKind, notifications::NotificationPermission, prelude::*};

#[cfg(all(
    feature = "desktop-updater",
    not(any(target_os = "ios", target_os = "android", target_arch = "wasm32"))
))]
use crate::state::{APP_VERSION, GITHUB_REPO};
use crate::{
    desktop_shell::GLOBAL_TOGGLE_SHORTCUT,
    i18n::AppLanguage,
    state::{AppAppearance, AppController, AppTab, ExportFormat, FilterSubTab, ThemeAccent},
    ui::{
        icons::{
            ICON_APPS, ICON_BELL, ICON_BRANCH, ICON_CHECK, ICON_CHIP, ICON_COPY, ICON_DEVICE,
            ICON_GLOBE, ICON_LOCK, ICON_MOON, ICON_PALETTE, ICON_RULE_LIST, ICON_SHIELD,
            ICON_SLIDERS, ICON_SUN, ICON_TARGET, glyph,
        },
        motion::{DURATION_FEEDBACK_MS, DURATION_STATE_MS, animated_ratio, reveal_on_mount},
        theme::{
            PAGE_MAX_WIDTH, Palette, SegmentPos, Space, action_button, badge, card,
            card_error_banner, card_header, connected_segment, danger_action_button,
            disclosure_button, divider, icon_action_button, inline_field_error, is_wide_layout,
            page_scroll_body, section_heading, text_input, toggle_switch, tone_tile,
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

/// Multi-language selector card with native-script pills & live OS locale auto-detect.
fn language_card(ctrl: AppController) -> View {
    let language = ctrl.language;
    let accent = ctrl.accent;

    card()
        .gap_3()
        .justify_between()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(card_header(ICON_GLOBE, move || {
                    SharedString::from(language.get().resolve().language_card_title())
                }))
                .child(badge(
                    move || SharedString::from(language.get().resolve().short_badge()),
                    move || accent.get().tokens().primary,
                    move || accent.get().tokens().soft,
                )),
        )
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .children(AppLanguage::ALL.into_iter().map(move |choice| {
                    let set_ctrl = ctrl.clone();
                    button()
                        .selected(move || language.get() == choice)
                        .accessibility_label(Some(format!("Language {}", choice.a11y_key()).into()))
                        .on_press(move || set_ctrl.select_language(choice))
                        .cursor_pointer()
                        .min_h(px(36.0))
                        .hit_slop(EdgeInsets::all(px(4.0)))
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .px_3()
                        .py_2()
                        .rounded_full()
                        .bg(move || {
                            if language.get() == choice {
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
                                if language.get() == choice {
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
                            text(move || {
                                let resolved = language.get().resolve();
                                choice.chip_label(resolved)
                            })
                            .text_size(px(12.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(move || {
                                if language.get() == choice {
                                    accent.get().tokens().on_primary
                                } else {
                                    Palette::TEXT_PRIMARY
                                }
                            })
                            .transition_colors()
                            .duration(DURATION_FEEDBACK_MS),
                        )
                })),
        )
        .child(
            text(move || language.get().resolve().language_hint())
                .text_size(px(11.0))
                .text_color(Palette::TEXT_MUTED),
        )
}

/// Clean Desktop integration card (macOS / Windows / Linux): Launch at Login & Global Hotkey.
fn desktop_integration_card(ctrl: AppController) -> impl IntoElement {
    let login_sig = ctrl.launch_at_login;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let login_ctrl = ctrl.clone();

    card()
        .gap_3()
        .child(card_header(ICON_DEVICE, move || {
            SharedString::from(language.get().resolve().desktop_tray_title())
        }))
        .child(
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
                            text(move || language.get().resolve().launch_at_login_title())
                                .text_size(px(14.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(Palette::TEXT_PRIMARY),
                        )
                        .child(
                            text(move || language.get().resolve().launch_at_login_desc())
                                .text_size(px(11.0))
                                .text_color(Palette::TEXT_MUTED),
                        ),
                )
                .child(toggle_switch(
                    move || login_sig.get(),
                    "Toggle Launch at Login",
                    accent,
                    move |_| login_ctrl.toggle_launch_at_login(),
                )),
        )
        .child({
            let retry_login = ctrl.clone();
            let dis_login = ctrl.clone();
            card_error_banner(
                ctrl.launch_login_error,
                move || SharedString::from(language.get().resolve().btn_retry()),
                move || retry_login.toggle_launch_at_login(),
                move || dis_login.launch_login_error.set(None),
                accent,
            )
        })
        .child(divider())
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    view().flex_1().min_w(px(0.0)).child(
                        text(move || language.get().resolve().desktop_hotkey_desc())
                            .text_size(px(12.0))
                            .text_color(Palette::TEXT_SECONDARY),
                    ),
                )
                .child(badge(
                    GLOBAL_TOGGLE_SHORTCUT,
                    Palette::TEXT_PRIMARY,
                    Palette::TONE,
                )),
        )
}

/// Appearance + Dynamic Accent Color Seed Picker.
fn appearance_and_theme_card(ctrl: AppController) -> View {
    let appearance = ctrl.appearance;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let appearance_ctrl = ctrl.clone();
    let choices = [
        (
            AppAppearance::System,
            "System",
            ICON_DEVICE,
            SegmentPos::First,
        ),
        (AppAppearance::Light, "Light", ICON_SUN, SegmentPos::Middle),
        (AppAppearance::Dark, "Dark", ICON_MOON, SegmentPos::Last),
    ];

    card()
        .gap_3()
        .justify_between()
        .child(card_header(ICON_PALETTE, move || {
            SharedString::from(language.get().resolve().appearance_theme_title())
        }))
        .child(
            view().flex_row().gap_1().children(choices.into_iter().map(
                move |(choice, a11y, icon_svg, pos)| {
                    let set_ctrl = appearance_ctrl.clone();
                    connected_segment(
                        Some(icon_svg),
                        move || {
                            SharedString::from(language.get().resolve().appearance_choice(choice))
                        },
                        format!("Theme {a11y}"),
                        pos,
                        move || appearance.get() == choice,
                        accent,
                        move || set_ctrl.select_appearance(choice),
                    )
                },
            )),
        )
        .child(
            view()
                .gap_2()
                .child(
                    text(move || language.get().resolve().accent_palette_label())
                        .text_size(px(12.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(Palette::TEXT_MUTED),
                )
                .child(view().flex_row().flex_wrap().gap_2().children(
                    ThemeAccent::ALL.into_iter().map(move |seed| {
                        let set_ctrl = ctrl.clone();
                        let tokens = seed.tokens();
                        button()
                            .selected(move || accent.get() == seed)
                            .accessibility_label(Some(format!("Accent {}", seed.label()).into()))
                            .on_press(move || set_ctrl.select_accent(seed))
                            .cursor_pointer()
                            .min_h(px(36.0))
                            .hit_slop(EdgeInsets::all(px(4.0)))
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .px_3()
                            .py_1()
                            .rounded_full()
                            .bg(move || {
                                if accent.get() == seed {
                                    tokens.soft
                                } else {
                                    Palette::TONE
                                }
                            })
                            .border_1()
                            .border_color(move || {
                                if accent.get() == seed {
                                    tokens.primary
                                } else {
                                    AdaptiveColor::TRANSPARENT
                                }
                            })
                            .transition()
                            .duration(DURATION_FEEDBACK_MS)
                            .ease_bezier(0.16, 1.0, 0.3, 1.0)
                            .hover(move |s| {
                                s.bg(move || {
                                    if accent.get() == seed {
                                        tokens.soft
                                    } else {
                                        Palette::TONE_HOVER
                                    }
                                })
                            })
                            .active(|s| s.scale(0.96).opacity(0.82))
                            .focus_visible(move |s| {
                                s.ring(px(2.0))
                                    .ring_color(tokens.primary)
                                    .ring_offset(px(1.5))
                            })
                            .child(
                                view()
                                    .w(px(18.0))
                                    .h(px(18.0))
                                    .rounded_full()
                                    .bg(tokens.swatch)
                                    .items_center()
                                    .justify_center()
                                    .child(when(
                                        move || accent.get() == seed,
                                        move || {
                                            let (op, _) = reveal_on_mount(0.0, 140.0);
                                            view().bind_opacity(&op).child(glyph(
                                                ICON_CHECK,
                                                11.0,
                                                tokens.on_primary,
                                            ))
                                        },
                                    )),
                            )
                            .child(
                                text(move || language.get().resolve().accent_label(seed))
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(move || {
                                        if accent.get() == seed {
                                            tokens.primary
                                        } else {
                                            Palette::TEXT_PRIMARY
                                        }
                                    })
                                    .transition_colors()
                                    .duration(DURATION_FEEDBACK_MS),
                            )
                    }),
                )),
        )
}

/// Selectable encrypted upstream DNS list.
fn upstream_dns_card(ctrl: AppController) -> impl IntoElement {
    let selected_id = ctrl.upstream_id;
    let accent = ctrl.accent;
    let language = ctrl.language;

    card()
        .gap_2()
        .child(card_header(ICON_LOCK, move || {
            SharedString::from(language.get().resolve().upstream_dns_title())
        }))
        .children(UPSTREAM_PRESETS.iter().map(move |preset| {
            let pick_ctrl = ctrl.clone();
            let id = preset.id;
            let fallback_sub = preset.subtitle;
            let proto_badge = preset.to_protocol().badge();

            button()
                .selected(move || selected_id.get() == id)
                .accessibility_label(Some(format!("Select upstream {}", preset.name).into()))
                .on_press(move || pick_ctrl.select_upstream(id))
                .cursor_pointer()
                .p_3()
                .rounded(px(16.0))
                .border_curve(BorderCurve::Continuous)
                .border_1()
                .border_color(move || {
                    if selected_id.get() == id {
                        accent.get().tokens().primary
                    } else {
                        AdaptiveColor::TRANSPARENT
                    }
                })
                .bg(move || {
                    if selected_id.get() == id {
                        accent.get().tokens().soft
                    } else {
                        Palette::TONE
                    }
                })
                .transition()
                .duration(DURATION_STATE_MS)
                .ease_bezier(0.16, 1.0, 0.3, 1.0)
                .hover(move |s| {
                    s.bg(move || {
                        if selected_id.get() == id {
                            accent.get().tokens().soft
                        } else {
                            Palette::TONE_HOVER
                        }
                    })
                })
                .active(|s| s.scale(0.985).opacity(0.86))
                .focus_visible(move |s| {
                    s.ring(px(2.0))
                        .ring_color(move || accent.get().tokens().primary)
                        .ring_offset(px(1.5))
                })
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            // Leading protocol squircle showing DoH / DoT transport badge.
                            view()
                                .w(px(34.0))
                                .h(px(34.0))
                                .rounded(px(11.0))
                                .border_curve(BorderCurve::Continuous)
                                .flex_shrink_0()
                                .items_center()
                                .justify_center()
                                .bg(move || {
                                    if selected_id.get() == id {
                                        accent.get().tokens().primary
                                    } else {
                                        Palette::CARD
                                    }
                                })
                                .transition_colors()
                                .duration(DURATION_STATE_MS)
                                .child(
                                    text(proto_badge)
                                        .text_size(px(10.0))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(move || {
                                            if selected_id.get() == id {
                                                accent.get().tokens().on_primary
                                            } else {
                                                Palette::TEXT_SECONDARY
                                            }
                                        })
                                        .transition_colors()
                                        .duration(DURATION_STATE_MS),
                                ),
                        )
                        .child(
                            view()
                                .flex_1()
                                .min_w(px(0.0))
                                .gap_1()
                                .child(
                                    text(preset.name)
                                        .text_size(px(13.0))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(Palette::TEXT_PRIMARY),
                                )
                                .child(
                                    text(move || {
                                        language.get().resolve().upstream_subtitle(id, fallback_sub)
                                    })
                                    .text_size(px(11.0))
                                    .text_color(Palette::TEXT_MUTED),
                                ),
                        )
                        .child(when(
                            move || selected_id.get() == id,
                            move || {
                                let (op, _) = reveal_on_mount(0.0, 150.0);
                                view()
                                    .bind_opacity(&op)
                                    .child(glyph(ICON_CHECK, 16.0, move || {
                                        accent.get().tokens().primary
                                    }))
                            },
                        )),
                )
        }))
}

/// Consolidated filtering engine options: CNAME uncloaking, DNS cache, and blocked DNS wire mode.
fn engine_options_card(ctrl: AppController) -> impl IntoElement {
    let current = ctrl.block_mode;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let cname_ctrl = ctrl.clone();
    let cache_ctrl = ctrl.clone();
    let modes = [
        (BlockMode::NullIp, ICON_RULE_LIST, SegmentPos::First),
        (BlockMode::NxDomain, ICON_GLOBE, SegmentPos::Middle),
        (BlockMode::Refused, ICON_TARGET, SegmentPos::Last),
    ];

    card()
        .gap_3()
        .child(card_header(ICON_BRANCH, move || {
            SharedString::from(language.get().resolve().engine_options_title())
        }))
        .child(engine_toggle_row(
            move || SharedString::from(language.get().resolve().cname_title()),
            move || SharedString::from(language.get().resolve().cname_desc()),
            ctrl.cname_uncloaking,
            "Toggle CNAME Uncloaking",
            accent,
            move |_| cname_ctrl.toggle_cname_uncloaking(),
        ))
        .child(divider())
        .child(engine_toggle_row(
            move || SharedString::from(language.get().resolve().dns_cache_title()),
            move || SharedString::from(language.get().resolve().dns_cache_desc()),
            ctrl.cache_enabled,
            "Toggle DNS Cache",
            accent,
            move |_| cache_ctrl.toggle_cache_enabled(),
        ))
        .child(divider())
        .child(
            view()
                .gap_2()
                .child(
                    text(move || language.get().resolve().blocked_dns_response_title())
                        .text_size(px(12.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(Palette::TEXT_SECONDARY),
                )
                .child(view().flex_row().gap_1().children(modes.into_iter().map(
                    move |(mode, icon_svg, pos)| {
                        let select_ctrl = ctrl.clone();
                        connected_segment(
                            Some(icon_svg),
                            move || {
                                let r = language.get().resolve();
                                SharedString::from(if is_wide_layout() {
                                    r.block_mode_full(mode)
                                } else {
                                    r.block_mode_short(mode)
                                })
                            },
                            mode.label(),
                            pos,
                            move || current.get() == mode,
                            accent,
                            move || select_ctrl.select_block_mode(mode),
                        )
                    },
                )))
                .child(
                    text(move || language.get().resolve().blocked_dns_response_hint())
                        .text_size(px(11.0))
                        .text_color(Palette::TEXT_MUTED),
                ),
        )
}

fn engine_toggle_row(
    title: impl IntoReactive<SharedString>,
    subtitle: impl IntoReactive<SharedString>,
    checked: Signal<bool>,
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
                        .text_size(px(14.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(Palette::TEXT_PRIMARY),
                )
                .child(
                    text(subtitle)
                        .text_size(px(11.0))
                        .text_color(Palette::TEXT_MUTED),
                ),
        )
        .child(toggle_switch(
            move || checked.get(),
            accessibility_label,
            accent,
            on_change,
        ))
}

/// Proportional memory-budget bar paired with live Local UDP DNS Proxy & Cache controls.
fn memory_proxy_and_cache_card(ctrl: AppController) -> impl IntoElement {
    let proxy_ctrl = ctrl.clone();
    let cache_ctrl = ctrl.clone();
    let copy_ctrl = ctrl.clone();
    let cmd_ctrl = ctrl.clone();
    let is_desktop = ctrl.platform.is_desktop;
    let proxy_addr = ctrl.local_proxy_addr;
    let cache_stats = ctrl.cache_stats;
    let engine_stats = ctrl.engine_stats;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let mem_ratio = animated_ratio(move || {
        let kb = engine_stats.get().estimated_memory_bytes as f32 / 1024.0;
        (kb / 15_360.0).clamp(0.06, 1.0)
    });

    card()
        .gap_3()
        .child(card_header(ICON_CHIP, move || {
            SharedString::from(language.get().resolve().memory_proxy_cache_title())
        }))
        .child(
            // Engine memory readout + proportional segmented usage bar.
            view()
                .gap_2()
                .child(
                    view()
                        .flex_row()
                        .items_baseline()
                        .justify_between()
                        .gap_2()
                        .child(
                            view()
                                .flex_row()
                                .items_baseline()
                                .gap_1()
                                .child(
                                    text(move || {
                                        let kb = engine_stats.get().estimated_memory_bytes / 1024;
                                        format!("{kb}")
                                    })
                                    .text_size(px(22.0))
                                    .font_weight(FontWeight::BOLD)
                                    .tabular_nums()
                                    .text_color(Palette::TEXT_PRIMARY),
                                )
                                .child(
                                    text(move || {
                                        language.get().resolve().ios_memory_ceiling_suffix()
                                    })
                                    .text_size(px(11.0))
                                    .text_color(Palette::TEXT_MUTED),
                                ),
                        ),
                )
                .child(
                    view()
                        .h(px(6.0))
                        .w_full()
                        .rounded_full()
                        .bg(Palette::TONE)
                        .overflow_hidden()
                        .flex_row()
                        .child(
                            view()
                                .h_full()
                                .w_full()
                                .rounded_full()
                                .origin_left()
                                .bg(move || accent.get().tokens().primary)
                                .transition_colors()
                                .duration(DURATION_STATE_MS)
                                .bind_transform(TransformKind::ScaleX, &mem_ratio),
                        ),
                ),
        )
        .child(divider())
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
                            text(move || language.get().resolve().local_udp_proxy_title())
                                .text_size(px(14.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(Palette::TEXT_PRIMARY),
                        )
                        .child(
                            text(move || {
                                let addr = proxy_addr.get();
                                language.get().resolve().fmt_proxy_status(addr.as_deref())
                            })
                            .text_size(px(11.0))
                            .tabular_nums()
                            .text_color(Palette::TEXT_MUTED),
                        ),
                )
                .child(action_button(
                    move || {
                        SharedString::from(
                            language
                                .get()
                                .resolve()
                                .btn_toggle_proxy(proxy_addr.get().is_some()),
                        )
                    },
                    "Toggle Local DNS Proxy",
                    true,
                    accent,
                    move || proxy_ctrl.toggle_local_dns_proxy(),
                )),
        )
        .child({
            let retry_proxy = ctrl.clone();
            let dis_proxy = ctrl.clone();
            card_error_banner(
                ctrl.proxy_error,
                move || SharedString::from(language.get().resolve().btn_retry()),
                move || retry_proxy.toggle_local_dns_proxy(),
                move || dis_proxy.proxy_error.set(None),
                accent,
            )
        })
        .child(divider())
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    view().flex_1().min_w(px(0.0)).child(
                        text(move || {
                            let s = cache_stats.get();
                            language
                                .get()
                                .resolve()
                                .fmt_cache_stats(s.entries, s.hits, s.misses)
                        })
                        .text_size(px(12.0))
                        .tabular_nums()
                        .text_color(Palette::TEXT_MUTED),
                    ),
                )
                .child(action_button(
                    move || SharedString::from(language.get().resolve().btn_clear_cache()),
                    "Clear DNS Cache",
                    false,
                    accent,
                    move || cache_ctrl.clear_dns_cache(),
                )),
        )
        .child(when(
            move || is_desktop,
            move || {
                let copy = copy_ctrl.clone();
                let cmd = cmd_ctrl.clone();
                tone_tile()
                    .gap_2()
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                text(move || language.get().resolve().system_dns_cmd_label())
                                    .text_size(px(11.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(Palette::TEXT_SECONDARY),
                            )
                            .child(icon_action_button(
                                ICON_COPY,
                                move || SharedString::from(language.get().resolve().btn_copy()),
                                "Copy System DNS Command",
                                false,
                                accent,
                                move || copy.copy_system_dns_command(),
                            )),
                    )
                    .child(
                        text(move || {
                            cmd.system_dns_command()
                                .map_or_else(String::new, |(_, c)| c)
                        })
                        .text_size(px(11.0))
                        .text_color(Palette::TEXT_PRIMARY),
                    )
            },
        ))
}

/// GitHub subscription smart-acceleration selector (`Auto / jsDelivr / GHProxy / Custom / Direct`)
/// & custom HTTPS mirror configuration card.
fn github_acceleration_card(ctrl: AppController) -> impl IntoElement {
    let mode_sig = ctrl.github_mirror_mode;
    let active_channel = ctrl.active_github_channel;
    let custom_mirror_input = ctrl.custom_mirror_input;
    let mirror_err = ctrl.mirror_input_error;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let apply_ctrl = ctrl.clone();
    let submit_ctrl = ctrl.clone();

    card()
        .gap_2()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(card_header(ICON_BRANCH, move || {
                    SharedString::from(language.get().resolve().github_accel_title())
                }))
                .child(badge(
                    move || {
                        let ch = active_channel.get();
                        SharedString::from(
                            language
                                .get()
                                .resolve()
                                .github_accel_badge(mode_sig.get(), ch.as_deref()),
                        )
                    },
                    move || {
                        if mode_sig.get() == GithubMirrorMode::Direct {
                            Palette::TEXT_SECONDARY
                        } else {
                            accent.get().tokens().primary
                        }
                    },
                    move || {
                        if mode_sig.get() == GithubMirrorMode::Direct {
                            Palette::TONE
                        } else {
                            accent.get().tokens().soft
                        }
                    },
                )),
        )
        .child(view().flex_row().flex_wrap().gap_2().children(
            GithubMirrorMode::ALL.into_iter().map(move |choice| {
                let pick_ctrl = ctrl.clone();
                button()
                    .selected(move || mode_sig.get() == choice)
                    .accessibility_label(Some(
                        format!("GitHub mirror {}", choice.a11y_key()).into(),
                    ))
                    .on_press(move || pick_ctrl.select_github_mirror_mode(choice))
                    .cursor_pointer()
                    .min_h(px(34.0))
                    .hit_slop(EdgeInsets::all(px(4.0)))
                    .px_3()
                    .py_1()
                    .rounded_full()
                    .items_center()
                    .justify_center()
                    .bg(move || {
                        if mode_sig.get() == choice {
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
                            if mode_sig.get() == choice {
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
                        text(move || language.get().resolve().github_mirror_mode_label(choice))
                            .text_size(px(12.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(move || {
                                if mode_sig.get() == choice {
                                    accent.get().tokens().on_primary
                                } else {
                                    Palette::TEXT_PRIMARY
                                }
                            })
                            .transition_colors()
                            .duration(DURATION_FEEDBACK_MS),
                    )
            }),
        ))
        .child(
            view()
                .gap_1()
                .child(
                    text(move || language.get().resolve().custom_mirror_label())
                        .text_size(px(11.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(Palette::TEXT_SECONDARY),
                )
                .child(
                    view()
                        .flex_row()
                        .gap_2()
                        .items_center()
                        .child(text_input(
                            custom_mirror_input,
                            move || {
                                language
                                    .get()
                                    .resolve()
                                    .custom_mirror_placeholder()
                                    .to_owned()
                            },
                            "Custom GitHub Mirror Input",
                            move |_: &str| submit_ctrl.apply_custom_github_mirror(),
                        ))
                        .child(action_button(
                            move || SharedString::from(language.get().resolve().btn_save()),
                            "Save Custom GitHub Mirror",
                            false,
                            accent,
                            move || apply_ctrl.apply_custom_github_mirror(),
                        )),
                )
                .child(inline_field_error(mirror_err)),
        )
        .child(
            text(move || language.get().resolve().github_accel_hint(mode_sig.get()))
                .text_size(px(11.0))
                .text_color(Palette::TEXT_MUTED),
        )
}

/// Desktop-only progressive-disclosure card for Layer 2 HTTPS Filtering (opt-in local CA),
/// HTTP/3 / ECH controls, and transparent editable SSL compatibility exclusions.
fn desktop_https_mitm_card(ctrl: AppController) -> impl IntoElement {
    let accent = ctrl.accent;
    let language = ctrl.language;
    let mitm_enabled = ctrl.https_mitm_enabled;
    let filter_h3 = ctrl.https_filter_http3;
    let strip_ech = ctrl.https_strip_ech;
    let exclusions = ctrl.ssl_exclusions;
    let tier_label = ctrl.runtime_tier().as_str();

    let toggle_mitm = ctrl.clone();
    let toggle_h3 = ctrl.clone();
    let toggle_ech = ctrl.clone();
    let add_excl_btn = ctrl.clone();
    let add_excl_submit = ctrl.clone();

    card()
        .test_id("desktop-https-mitm-card")
        .gap_3()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(card_header(ICON_LOCK, move || {
                    SharedString::from(language.get().resolve().desktop_https_card_title())
                }))
                .child(badge(tier_label, Palette::TEXT_SECONDARY, Palette::TONE)),
        )
        .child(engine_toggle_row(
            move || SharedString::from(language.get().resolve().desktop_https_toggle_title()),
            move || SharedString::from(language.get().resolve().desktop_https_toggle_desc()),
            mitm_enabled,
            "Toggle HTTPS Filtering",
            accent,
            move |_| toggle_mitm.request_toggle_https_mitm(),
        ))
        .child(when(
            move || mitm_enabled.get(),
            move || {
                let h3_ctrl = toggle_h3.clone();
                let ech_ctrl = toggle_ech.clone();
                view()
                    .gap_2()
                    .child(divider())
                    .child(engine_toggle_row(
                        move || {
                            SharedString::from(language.get().resolve().desktop_https_h3_title())
                        },
                        move || {
                            SharedString::from(language.get().resolve().desktop_https_h3_desc())
                        },
                        filter_h3,
                        "Toggle HTTP/3 Filtering",
                        accent,
                        move |_| h3_ctrl.toggle_https_filter_http3(),
                    ))
                    .child(divider())
                    .child(engine_toggle_row(
                        move || {
                            SharedString::from(language.get().resolve().desktop_https_ech_title())
                        },
                        move || {
                            SharedString::from(language.get().resolve().desktop_https_ech_desc())
                        },
                        strip_ech,
                        "Toggle Strip ECH Parameter",
                        accent,
                        move |_| ech_ctrl.toggle_https_strip_ech(),
                    ))
            },
        ))
        .child(divider())
        .child(
            view()
                .gap_2()
                .child(
                    text(move || language.get().resolve().desktop_ssl_exclusions_title())
                        .text_size(px(12.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(Palette::TEXT_SECONDARY),
                )
                .child(
                    view()
                        .flex_row()
                        .gap_2()
                        .items_center()
                        .child(text_input(
                            ctrl.new_ssl_exclusion_input,
                            move || {
                                language
                                    .get()
                                    .resolve()
                                    .desktop_ssl_exclusions_placeholder()
                                    .to_owned()
                            },
                            "SSL Exclusion Pattern Input",
                            move |_: &str| add_excl_submit.add_ssl_exclusion_from_input(),
                        ))
                        .child(action_button(
                            move || SharedString::from(language.get().resolve().btn_add_app()),
                            "Add SSL Exclusion",
                            false,
                            accent,
                            move || add_excl_btn.add_ssl_exclusion_from_input(),
                        )),
                )
                .child(view().flex_row().flex_wrap().gap_2().child(each(
                    exclusions,
                    |pat: &String| pat.clone(),
                    move |pat_sig, _| {
                        let del_ctrl = ctrl.clone();
                        let pat = pat_sig.get_untracked();
                        button()
                            .accessibility_label(Some(format!("Remove SSL exclusion {pat}").into()))
                            .on_press(move || del_ctrl.remove_ssl_exclusion(&pat))
                            .cursor_pointer()
                            .px_3()
                            .py_1()
                            .rounded_full()
                            .bg(Palette::TONE)
                            .child(
                                text(move || format!("{} ×", pat_sig.get()))
                                    .text_size(px(11.0))
                                    .text_color(Palette::TEXT_PRIMARY),
                            )
                    },
                ))),
        )
}

/// Desktop-only Stealth Mode & AntiDPI configuration card.
fn desktop_stealth_antidpi_card(ctrl: AppController) -> impl IntoElement {
    let accent = ctrl.accent;
    let language = ctrl.language;
    let stealth = ctrl.stealth_enabled;
    let strip_tracking = ctrl.stealth_strip_tracking;
    let dnt_gpc = ctrl.stealth_dnt_gpc;
    let hide_ref = ctrl.stealth_hide_referrer;
    let block_webrtc = ctrl.stealth_block_webrtc;
    let antidpi = ctrl.antidpi_enabled;

    let c_master = ctrl.clone();
    let c_track = ctrl.clone();
    let c_dnt = ctrl.clone();
    let c_ref = ctrl.clone();
    let c_rtc = ctrl.clone();
    let c_dpi = ctrl;

    card()
        .test_id("desktop-stealth-antidpi-card")
        .gap_3()
        .child(card_header(ICON_SHIELD, move || {
            SharedString::from(language.get().resolve().desktop_stealth_card_title())
        }))
        .child(engine_toggle_row(
            move || SharedString::from(language.get().resolve().desktop_stealth_master_title()),
            move || SharedString::from(language.get().resolve().desktop_stealth_master_desc()),
            stealth,
            "Toggle Stealth Mode",
            accent,
            move |_| c_master.toggle_stealth_enabled(),
        ))
        .child(when(
            move || stealth.get(),
            move || {
                let t = c_track.clone();
                let d = c_dnt.clone();
                let r = c_ref.clone();
                let w = c_rtc.clone();
                view()
                    .gap_2()
                    .child(divider())
                    .child(engine_toggle_row(
                        move || {
                            SharedString::from(
                                language.get().resolve().desktop_stealth_tracking_title(),
                            )
                        },
                        move || {
                            SharedString::from(
                                language.get().resolve().desktop_stealth_tracking_desc(),
                            )
                        },
                        strip_tracking,
                        "Toggle Strip Tracking Params",
                        accent,
                        move |_| t.toggle_stealth_strip_tracking(),
                    ))
                    .child(divider())
                    .child(engine_toggle_row(
                        move || {
                            SharedString::from(language.get().resolve().desktop_stealth_dnt_title())
                        },
                        move || {
                            SharedString::from(language.get().resolve().desktop_stealth_dnt_desc())
                        },
                        dnt_gpc,
                        "Toggle DNT and GPC",
                        accent,
                        move |_| d.toggle_stealth_dnt_gpc(),
                    ))
                    .child(divider())
                    .child(engine_toggle_row(
                        move || {
                            SharedString::from(language.get().resolve().desktop_stealth_ref_title())
                        },
                        move || {
                            SharedString::from(language.get().resolve().desktop_stealth_ref_desc())
                        },
                        hide_ref,
                        "Toggle Hide Third-Party Referer",
                        accent,
                        move |_| r.toggle_stealth_hide_referrer(),
                    ))
                    .child(divider())
                    .child(engine_toggle_row(
                        move || {
                            SharedString::from(
                                language.get().resolve().desktop_stealth_webrtc_title(),
                            )
                        },
                        move || {
                            SharedString::from(
                                language.get().resolve().desktop_stealth_webrtc_desc(),
                            )
                        },
                        block_webrtc,
                        "Toggle Block WebRTC",
                        accent,
                        move |_| w.toggle_stealth_block_webrtc(),
                    ))
            },
        ))
        .child(divider())
        .child(engine_toggle_row(
            move || SharedString::from(language.get().resolve().desktop_antidpi_title()),
            move || SharedString::from(language.get().resolve().desktop_antidpi_desc()),
            antidpi,
            "Toggle AntiDPI",
            accent,
            move |_| c_dpi.toggle_antidpi_enabled(),
        ))
}

/// Desktop-only Advanced DNS (`sdns://` Stamp, Browser DoH intercept, Sequoia Private Relay,
/// Fallback Domains), Filtered Apps scanner, and strictly opt-in HAR diagnostics card.
fn desktop_advanced_dns_and_apps_card(ctrl: AppController) -> impl IntoElement {
    let accent = ctrl.accent;
    let language = ctrl.language;
    let filter_doh = ctrl.dns_filter_browser_doh;
    let sequoia = ctrl.dns_sequoia_private_relay;
    let fallback_domains = ctrl.dns_fallback_domains;
    let har_enabled = ctrl.har_recording_enabled;
    let apps = ctrl.filtered_apps;

    let c_doh = ctrl.clone();
    let c_seq = ctrl.clone();
    let c_sdns_apply = ctrl.clone();
    let c_sdns_submit = ctrl.clone();
    let c_reset_fb = ctrl.clone();
    let c_har = ctrl.clone();
    let c_scan = ctrl.clone();
    let is_tier1 = ctrl.runtime_tier() == adshield_proto::RuntimeTier::MacOsNetExt;

    card()
        .test_id("desktop-advanced-dns-card")
        .gap_3()
        .child(card_header(ICON_GLOBE, move || {
            SharedString::from(language.get().resolve().desktop_adv_dns_card_title())
        }))
        .child(engine_toggle_row(
            move || SharedString::from(language.get().resolve().desktop_doh_intercept_title()),
            move || SharedString::from(language.get().resolve().desktop_doh_intercept_desc()),
            filter_doh,
            "Toggle Browser DoH Interception",
            accent,
            move |_| c_doh.toggle_dns_filter_browser_doh(),
        ))
        .child(divider())
        .child(engine_toggle_row(
            move || SharedString::from(language.get().resolve().desktop_sequoia_relay_title()),
            move || SharedString::from(language.get().resolve().desktop_sequoia_relay_desc()),
            sequoia,
            "Toggle Sequoia Private Relay Workaround",
            accent,
            move |_| c_seq.toggle_dns_sequoia_private_relay(),
        ))
        .child(divider())
        .child(
            view()
                .gap_1()
                .child(
                    text(move || language.get().resolve().desktop_sdns_label())
                        .text_size(px(12.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(Palette::TEXT_SECONDARY),
                )
                .child(
                    view()
                        .flex_row()
                        .gap_2()
                        .items_center()
                        .child(text_input(
                            ctrl.sdns_stamp_input,
                            move || {
                                language
                                    .get()
                                    .resolve()
                                    .desktop_sdns_placeholder()
                                    .to_owned()
                            },
                            "Custom SDNS Stamp Input",
                            move |_: &str| c_sdns_submit.apply_sdns_stamp_from_input(),
                        ))
                        .child(action_button(
                            move || SharedString::from(language.get().resolve().btn_apply()),
                            "Apply Custom SDNS Stamp",
                            false,
                            accent,
                            move || c_sdns_apply.apply_sdns_stamp_from_input(),
                        )),
                )
                .child(inline_field_error(ctrl.sdns_input_error)),
        )
        .child(divider())
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(
                    text(move || {
                        language
                            .get()
                            .resolve()
                            .desktop_fallback_domains_summary(fallback_domains.get().len())
                    })
                    .text_size(px(12.0))
                    .text_color(Palette::TEXT_SECONDARY),
                )
                .child(action_button(
                    move || SharedString::from(language.get().resolve().btn_reset_fallback()),
                    "Reset Fallback Domains",
                    false,
                    accent,
                    move || c_reset_fb.reset_dns_fallback_domains(),
                )),
        )
        .child(divider())
        .child(engine_toggle_row(
            move || SharedString::from(language.get().resolve().desktop_har_title()),
            move || SharedString::from(language.get().resolve().desktop_har_desc()),
            har_enabled,
            "Toggle HAR Recording",
            accent,
            move |_| c_har.toggle_har_recording(),
        ))
        .child(divider())
        .child(
            view()
                .gap_2()
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            text(move || language.get().resolve().desktop_apps_title())
                                .text_size(px(12.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(Palette::TEXT_SECONDARY),
                        )
                        .child(action_button(
                            move || SharedString::from(language.get().resolve().btn_scan_apps()),
                            "Scan Desktop Applications",
                            false,
                            accent,
                            move || c_scan.scan_desktop_applications(),
                        )),
                )
                .child(when(
                    move || !is_tier1,
                    move || {
                        text(move || language.get().resolve().desktop_apps_tier1_hint())
                            .text_size(px(11.0))
                            .text_color(Palette::TEXT_MUTED)
                    },
                ))
                .child(each(
                    apps,
                    |app: &adshield_proto::FilteredAppEntry| app.bundle_id.clone(),
                    move |app_sig, _| {
                        let toggle_app = ctrl.clone();
                        let bid = app_sig.get_untracked().bundle_id;
                        view()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .px_3()
                            .py_2()
                            .rounded(px(12.0))
                            .border_curve(BorderCurve::Continuous)
                            .bg(Palette::TONE)
                            .child(
                                text(move || app_sig.get().display_name)
                                    .text_size(px(12.0))
                                    .text_color(Palette::TEXT_PRIMARY),
                            )
                            .child(action_button(
                                move || {
                                    SharedString::from(if app_sig.get().enabled {
                                        "ON"
                                    } else {
                                        "OFF"
                                    })
                                },
                                format!("Toggle filtered app {bid}"),
                                false,
                                accent,
                                move || toggle_app.toggle_filtered_app(&bid),
                            ))
                    },
                )),
        )
}

/// Mobile Silent Background & Status Notification configuration card for Android and iOS:
/// toggles, direct OS permission / battery-whitelist shortcuts, guide restore, and keep-alive tips.
fn mobile_background_card(ctrl: AppController) -> impl IntoElement {
    let is_ios = ctrl.platform.is_ios;
    let is_android = ctrl.platform.is_android;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let notif_perm = ctrl.notif_permission;
    let show_status = ctrl.show_status_notification;
    let silent_bg = ctrl.background_silent_mode;
    let guide_dismissed = ctrl.mobile_guide_dismissed;
    let battery_ok = ctrl.battery_unrestricted;
    let battery_confirmed = ctrl.battery_unrestricted_confirmed;
    let battery_visited = ctrl.battery_setup_visited;
    let private_dns = ctrl.private_dns_host;

    let toggle_status_ctrl = ctrl.clone();
    let toggle_silent_ctrl = ctrl.clone();
    let perm_ctrl = ctrl.clone();
    let battery_ctrl = ctrl.clone();
    let battery_confirm_ctrl = ctrl.clone();
    let net_ctrl = ctrl.clone();
    let settings_ctrl = ctrl.clone();
    let reopen_ctrl = ctrl.clone();

    card()
        .test_id("mobile-background-settings-card")
        .gap_3()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(card_header(ICON_BELL, move || {
                    SharedString::from(language.get().resolve().mobile_bg_card_title())
                }))
                .child(badge(
                    move || {
                        let lang = language.get().resolve();
                        SharedString::from(match notif_perm.get() {
                            NotificationPermission::Granted => lang.mobile_bg_badge_granted(),
                            NotificationPermission::Denied => lang.mobile_bg_badge_denied(),
                            NotificationPermission::Default
                            | NotificationPermission::Unavailable => lang.mobile_bg_badge_pending(),
                        })
                    },
                    move || match notif_perm.get() {
                        NotificationPermission::Granted => Palette::ALLOWED,
                        NotificationPermission::Denied => Palette::AMBER,
                        NotificationPermission::Default | NotificationPermission::Unavailable => {
                            accent.get().tokens().primary
                        }
                    },
                    move || match notif_perm.get() {
                        NotificationPermission::Granted => Palette::ALLOWED_SOFT,
                        NotificationPermission::Denied => Palette::AMBER_SOFT,
                        NotificationPermission::Default | NotificationPermission::Unavailable => {
                            accent.get().tokens().soft
                        }
                    },
                )),
        )
        .child(engine_toggle_row(
            move || SharedString::from(language.get().resolve().mobile_toggle_status_notif_title()),
            move || {
                SharedString::from(
                    language
                        .get()
                        .resolve()
                        .mobile_toggle_status_notif_desc(is_ios),
                )
            },
            show_status,
            "Toggle Lock-Screen Status Display",
            accent,
            move |_| toggle_status_ctrl.toggle_status_notification(),
        ))
        .child(divider())
        .child(engine_toggle_row(
            move || SharedString::from(language.get().resolve().mobile_toggle_silent_bg_title()),
            move || {
                SharedString::from(
                    language
                        .get()
                        .resolve()
                        .mobile_toggle_silent_bg_desc(is_ios),
                )
            },
            silent_bg,
            "Toggle Silent Background Mode",
            accent,
            move |_| toggle_silent_ctrl.toggle_background_silent_mode(),
        ))
        .child(divider())
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(action_button(
                    move || {
                        let lang = language.get().resolve();
                        SharedString::from(match notif_perm.get() {
                            NotificationPermission::Granted => lang.btn_sync_status_now(),
                            NotificationPermission::Denied => lang.btn_go_configure(),
                            NotificationPermission::Default
                            | NotificationPermission::Unavailable => lang.btn_authorize_now(),
                        })
                    },
                    "Request Notification Permission",
                    true,
                    accent,
                    move || perm_ctrl.request_mobile_notification_permission(),
                ))
                .child(when(
                    move || is_android,
                    move || {
                        let bat = battery_ctrl.clone();
                        action_button(
                            move || {
                                SharedString::from(language.get().resolve().btn_battery_whitelist())
                            },
                            "Request Battery Optimization Whitelist",
                            false,
                            accent,
                            move || bat.request_android_battery_whitelist(),
                        )
                    },
                ))
                .child(when(
                    move || {
                        is_android
                            && battery_visited.get()
                            && battery_ok.get() != Some(true)
                            && !battery_confirmed.get()
                    },
                    move || {
                        let confirm = battery_confirm_ctrl.clone();
                        action_button(
                            move || {
                                SharedString::from(
                                    language.get().resolve().btn_confirm_battery_unrestricted(),
                                )
                            },
                            "Confirm Battery Unrestricted In Settings",
                            true,
                            accent,
                            move || confirm.confirm_android_battery_unrestricted(),
                        )
                    },
                ))
                .child(action_button(
                    move || SharedString::from(language.get().resolve().btn_app_settings()),
                    "Open Mobile System Settings",
                    false,
                    accent,
                    move || settings_ctrl.open_mobile_system_settings(),
                ))
                .child(when(
                    move || guide_dismissed.get(),
                    move || {
                        let reopen = reopen_ctrl.clone();
                        action_button(
                            move || SharedString::from(language.get().resolve().btn_reopen_guide()),
                            "Reopen Background Guide",
                            false,
                            accent,
                            move || reopen.reopen_mobile_background_guide(),
                        )
                    },
                )),
        )
        .child(when(
            move || is_android && private_dns.get().is_some(),
            move || {
                let dns_ctrl = net_ctrl.clone();
                view()
                    .test_id("android-private-dns-warning")
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .flex_wrap()
                    .gap_2()
                    .px_3()
                    .py_2()
                    .rounded(px(14.0))
                    .border_curve(BorderCurve::Continuous)
                    .bg(Palette::AMBER_SOFT)
                    .child(
                        view()
                            .flex_1()
                            .min_w(px(180.0))
                            .gap_1()
                            .child(
                                text(move || language.get().resolve().android_private_dns_title())
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(Palette::AMBER),
                            )
                            .child(
                                text(move || {
                                    let host = private_dns.get().unwrap_or_default();
                                    language.get().resolve().fmt_android_private_dns_desc(&host)
                                })
                                .text_size(px(11.0))
                                .text_color(Palette::TEXT_SECONDARY),
                            ),
                    )
                    .child(action_button(
                        move || {
                            SharedString::from(language.get().resolve().btn_open_network_settings())
                        },
                        "Open Android Network Settings",
                        false,
                        accent,
                        move || dns_ctrl.open_android_network_settings(),
                    ))
            },
        ))
        .child(
            tone_tile().px_3().py_2().child(
                text(move || language.get().resolve().mobile_oem_keepalive_tip(is_ios))
                    .text_size(px(11.0))
                    .text_color(Palette::TEXT_SECONDARY),
            ),
        )
}

fn android_bypass_card(ctrl: AppController) -> impl IntoElement {
    let add_ctrl = ctrl.clone();
    let submit_ctrl = ctrl.clone();
    let apps = ctrl.bypassed_apps;
    let accent = ctrl.accent;
    let language = ctrl.language;

    card()
        .gap_3()
        .child(card_header(ICON_APPS, move || {
            SharedString::from(language.get().resolve().android_bypass_title())
        }))
        .child(
            text(move || language.get().resolve().android_bypass_desc())
                .text_size(px(11.0))
                .text_color(Palette::TEXT_MUTED),
        )
        .child(
            view()
                .gap_1()
                .child(
                    view()
                        .flex_row()
                        .gap_2()
                        .items_center()
                        .child(text_input(
                            ctrl.new_bypass_app,
                            move || language.get().resolve().bypass_pkg_placeholder().to_owned(),
                            "Bypass App Package Input",
                            move |_: &str| submit_ctrl.add_bypassed_app_from_input(),
                        ))
                        .child(action_button(
                            move || SharedString::from(language.get().resolve().btn_add_app()),
                            "Add Bypassed App",
                            false,
                            accent,
                            move || add_ctrl.add_bypassed_app_from_input(),
                        )),
                )
                .child(inline_field_error(ctrl.bypass_input_error)),
        )
        .child(when(
            move || apps.get().is_empty(),
            move || {
                tone_tile().items_center().py_3().child(
                    text(move || language.get().resolve().android_bypass_empty())
                        .text_size(px(12.0))
                        .text_color(Palette::TEXT_MUTED),
                )
            },
        ))
        .child(each(
            apps,
            |pkg: &String| pkg.clone(),
            move |pkg_sig, _| {
                let del_ctrl = ctrl.clone();
                let pkg = pkg_sig.get_untracked();
                view()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .px_3()
                    .py_2()
                    .rounded(px(14.0))
                    .border_curve(BorderCurve::Continuous)
                    .bg(Palette::TONE)
                    .child(
                        view().flex_1().min_w(px(0.0)).child(
                            text(move || pkg_sig.get())
                                .truncate()
                                .text_size(px(13.0))
                                .text_color(Palette::TEXT_PRIMARY),
                        ),
                    )
                    .child(action_button(
                        move || SharedString::from(language.get().resolve().btn_remove()),
                        format!("Remove bypassed app {pkg}"),
                        false,
                        accent,
                        move || del_ctrl.remove_bypassed_app(&pkg),
                    ))
            },
        ))
}

fn ios_integration_card(ctrl: AppController) -> impl IntoElement {
    let jump_safari = ctrl.clone();
    let jump_profile = ctrl.clone();
    let accent = ctrl.accent;
    let language = ctrl.language;

    card()
        .gap_3()
        .child(card_header(ICON_SHIELD, move || {
            SharedString::from(language.get().resolve().ios_integration_title())
        }))
        .child(
            text(move || language.get().resolve().ios_quick_setup_desc())
                .text_size(px(12.0))
                .text_color(Palette::TEXT_MUTED),
        )
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(action_button(
                    "Safari JSON",
                    "Open Safari JSON Export",
                    false,
                    accent,
                    move || {
                        jump_safari.select_export_format(ExportFormat::SafariJson);
                        jump_safari.filter_subtab.set(FilterSubTab::Export);
                        jump_safari.active_tab.set(AppTab::Filters);
                    },
                ))
                .child(action_button(
                    "iOS .mobileconfig",
                    "Open iOS DNS Profile Export",
                    false,
                    accent,
                    move || {
                        jump_profile.select_export_format(ExportFormat::IosMobileConfig);
                        jump_profile.filter_subtab.set(FilterSubTab::Export);
                        jump_profile.active_tab.set(AppTab::Filters);
                    },
                )),
        )
}

fn privacy_legal_card(ctrl: AppController) -> impl IntoElement {
    let review_ctrl = ctrl.clone();
    let logging_ctrl = ctrl.clone();
    let clear_ctrl = ctrl.clone();
    let notices_ctrl = ctrl.clone();
    let consent_accepted = ctrl.privacy_consent_accepted;
    let accent = ctrl.accent;
    let language = ctrl.language;

    card()
        .test_id("privacy-legal-card")
        .gap_3()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(card_header(ICON_LOCK, move || {
                    SharedString::from(language.get().resolve().privacy_legal_card_title())
                }))
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .flex_wrap()
                        .gap_1()
                        .child(badge("Apache-2.0", Palette::TEXT_SECONDARY, Palette::TONE))
                        .child(badge(
                            move || {
                                SharedString::from(
                                    language
                                        .get()
                                        .resolve()
                                        .privacy_consent_badge(consent_accepted.get()),
                                )
                            },
                            move || {
                                if consent_accepted.get() {
                                    Palette::ALLOWED
                                } else {
                                    Palette::TEXT_SECONDARY
                                }
                            },
                            move || {
                                if consent_accepted.get() {
                                    Palette::ALLOWED_SOFT
                                } else {
                                    Palette::TONE
                                }
                            },
                        )),
                ),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(
                    view().flex_1().min_w(px(180.0)).child(
                        text(move || language.get().resolve().privacy_summary_desc())
                            .text_size(px(12.0))
                            .text_color(Palette::TEXT_SECONDARY),
                    ),
                )
                .child(action_button(
                    move || {
                        SharedString::from(language.get().resolve().btn_review_privacy_disclosure())
                    },
                    "Review Privacy Disclosure",
                    false,
                    accent,
                    move || review_ctrl.open_privacy_disclosure(),
                )),
        )
        .child(divider())
        .child(engine_toggle_row(
            move || SharedString::from(language.get().resolve().query_logging_title()),
            move || SharedString::from(language.get().resolve().query_logging_desc()),
            ctrl.query_logging_enabled,
            "Toggle In-Memory Activity Log",
            accent,
            move |_| logging_ctrl.toggle_query_logging(),
        ))
        .child(divider())
        .child(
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
                            text(move || language.get().resolve().clear_local_data_title())
                                .text_size(px(14.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(Palette::TEXT_PRIMARY),
                        )
                        .child(
                            text(move || language.get().resolve().clear_local_data_desc())
                                .text_size(px(11.0))
                                .text_color(Palette::TEXT_MUTED),
                        ),
                )
                .child(danger_action_button(
                    move || SharedString::from(language.get().resolve().btn_clear_all_data()),
                    "Clear All Local Data & Logs",
                    accent,
                    move || clear_ctrl.request_clear_all_local_data(),
                )),
        )
        .child(divider())
        .child(
            tone_tile().gap_2().child(
                view()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        view()
                            .flex_1()
                            .min_w(px(180.0))
                            .gap_1()
                            .child(
                                text(move || language.get().resolve().licenses_title())
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(Palette::TEXT_PRIMARY),
                            )
                            .child(
                                text(move || language.get().resolve().licenses_desc())
                                    .text_size(px(11.0))
                                    .text_color(Palette::TEXT_MUTED),
                            ),
                    )
                    .child(action_button(
                        move || {
                            SharedString::from(
                                language.get().resolve().btn_view_open_source_notices(),
                            )
                        },
                        "View Open-Source Notices",
                        false,
                        accent,
                        move || notices_ctrl.open_open_source_notices(),
                    )),
            ),
        )
}

#[cfg(all(
    feature = "desktop-updater",
    not(any(target_os = "ios", target_os = "android", target_arch = "wasm32"))
))]
fn updates_card(ctrl: AppController) -> impl IntoElement {
    let check_ctrl = ctrl.clone();
    let open_ctrl = ctrl.clone();
    let accent = ctrl.accent;
    let language = ctrl.language;
    let checking = ctrl.checking_updates;
    let available = ctrl.available_update_version;

    card()
        .flex_row()
        .items_center()
        .justify_between()
        .flex_wrap()
        .gap_3()
        .child(
            view()
                .flex_1()
                .min_w(px(200.0))
                .gap_1()
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .flex_wrap()
                        .gap_2()
                        .child(
                            text(move || language.get().resolve().updates_card_title())
                                .text_size(px(14.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(Palette::TEXT_PRIMARY),
                        )
                        .child(badge(
                            move || {
                                if let Some(next) = available.get() {
                                    SharedString::from(format!("v{APP_VERSION} → v{next}"))
                                } else {
                                    SharedString::from(format!("v{APP_VERSION}"))
                                }
                            },
                            move || {
                                if available.get().is_some() {
                                    Palette::ALLOWED_SOFT
                                } else {
                                    Palette::SURFACE_ALT
                                }
                            },
                            move || {
                                if available.get().is_some() {
                                    Palette::ALLOWED
                                } else {
                                    Palette::TEXT_SECONDARY
                                }
                            },
                        )),
                )
                .child(
                    text(move || {
                        language
                            .get()
                            .resolve()
                            .fmt_updates_card_desc(APP_VERSION, GITHUB_REPO)
                    })
                    .text_size(px(11.0))
                    .text_color(Palette::TEXT_MUTED),
                ),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .flex_wrap()
                .gap_2()
                .child(action_button(
                    move || {
                        let lang = language.get().resolve();
                        SharedString::from(if checking.get() {
                            lang.btn_checking_updates()
                        } else {
                            lang.btn_check_updates()
                        })
                    },
                    "Check for Updates",
                    true,
                    accent,
                    move || check_ctrl.check_for_updates(false),
                ))
                .child(action_button(
                    move || SharedString::from(language.get().resolve().btn_github_releases()),
                    "Open GitHub Releases",
                    false,
                    accent,
                    move || open_ctrl.open_github_releases(),
                )),
        )
}

fn reset_card(ctrl: AppController) -> impl IntoElement {
    let reset_ctrl = ctrl.clone();
    let accent = ctrl.accent;
    let language = ctrl.language;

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
                .gap_1()
                .child(
                    text(move || language.get().resolve().restore_defaults_title())
                        .text_size(px(14.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(Palette::TEXT_PRIMARY),
                )
                .child(
                    text(move || language.get().resolve().restore_defaults_desc())
                        .text_size(px(11.0))
                        .text_color(Palette::TEXT_MUTED),
                ),
        )
        .child(danger_action_button(
            move || SharedString::from(language.get().resolve().btn_reset_defaults()),
            "Reset All Settings",
            accent,
            move || reset_ctrl.request_reset_defaults(),
        ))
}
