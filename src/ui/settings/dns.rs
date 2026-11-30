//! Advanced DNS & Engine Settings cards: encrypted upstream DNS selector,
//! filtering engine options, memory/proxy/cache controls, and GitHub acceleration.

use nsh_base::button;
use nsh_core::{TransformKind, prelude::*};

use crate::{
    state::{AppController, BlockMode, GithubMirrorMode, UPSTREAM_PRESETS},
    ui::{
        icons::{
            ICON_BRANCH, ICON_CHECK, ICON_CHIP, ICON_GLOBE, ICON_LOCK, ICON_RULE_LIST, ICON_TARGET,
            glyph,
        },
        motion::{DURATION_STATE_MS, animated_ratio, reveal_on_mount},
        theme::{
            FONT_MONO, Leading, PROSE_MAX_WIDTH, Palette, Radius, SegmentPos, Tracking, Type,
            action_button, badge, card, card_error_banner, card_header, connected_segment,
            copy_action_button, divider, inline_field_error, input_action_row, is_wide_layout,
            pill_choice_button, text_input, toggle_row, tone_tile,
        },
    },
};

/// Selectable encrypted upstream DNS list.
pub(super) fn upstream_dns_card(ctrl: AppController) -> View {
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
                .rounded(px(Radius::TILE))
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
                                .rounded(px(Radius::ICON_TILE))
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
                                        .text_size(px(Type::MICRO))
                                        .letter_spacing(px(Tracking::MICRO))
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
                                        .text_size(px(Type::BODY))
                                        .line_height(px(Leading::BODY))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(Palette::TEXT_PRIMARY),
                                )
                                .child(
                                    text(move || {
                                        language.get().resolve().upstream_subtitle(id, fallback_sub)
                                    })
                                    .text_size(px(Type::CAPTION))
                                    .line_height(px(Leading::CAPTION))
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
pub(super) fn engine_options_card(ctrl: AppController) -> View {
    let current = ctrl.block_mode;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let cname_ctrl = ctrl.clone();
    let cache_ctrl = ctrl.clone();
    let cname_sig = ctrl.cname_uncloaking;
    let cache_sig = ctrl.cache_enabled;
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
        .child(toggle_row(
            move || SharedString::from(language.get().resolve().cname_title()),
            move || SharedString::from(language.get().resolve().cname_desc()),
            move || cname_sig.get(),
            "Toggle CNAME Uncloaking",
            accent,
            move |_| cname_ctrl.toggle_cname_uncloaking(),
        ))
        .child(divider())
        .child(toggle_row(
            move || SharedString::from(language.get().resolve().dns_cache_title()),
            move || SharedString::from(language.get().resolve().dns_cache_desc()),
            move || cache_sig.get(),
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
                        .text_size(px(Type::LABEL))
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
                        .max_w(px(PROSE_MAX_WIDTH))
                        .text_size(px(Type::CAPTION))
                        .line_height(px(Leading::CAPTION))
                        .text_pretty()
                        .text_color(Palette::TEXT_MUTED),
                ),
        )
}

/// Proportional memory-budget bar paired with live Local UDP DNS Proxy & Cache controls.
pub(super) fn memory_proxy_and_cache_card(ctrl: AppController) -> View {
    let proxy_ctrl = ctrl.clone();
    let cache_ctrl = ctrl.clone();
    let copy_ctrl = ctrl.clone();
    let cmd_ctrl = ctrl.clone();
    let copy_proxy_cmd_ctrl = ctrl.clone();
    let proxy_cmd_ctrl = ctrl.clone();
    let has_proxy_cmd = ctrl.system_proxy_command().is_some();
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
                                    .text_size(px(Type::METRIC))
                                    .line_height(px(Leading::METRIC))
                                    .letter_spacing(px(Tracking::METRIC))
                                    .font_weight(FontWeight::BOLD)
                                    .tabular_nums()
                                    .text_color(Palette::TEXT_PRIMARY),
                                )
                                .child(
                                    text(move || {
                                        language.get().resolve().ios_memory_ceiling_suffix()
                                    })
                                    .text_size(px(Type::CAPTION))
                                    .line_height(px(Leading::CAPTION))
                                    .tabular_nums()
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
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    view()
                        .flex_1()
                        .min_w(px(160.0))
                        .gap_1()
                        .child(
                            text(move || language.get().resolve().local_udp_proxy_title())
                                .text_size(px(Type::SUBHEAD))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(Palette::TEXT_PRIMARY),
                        )
                        .child(
                            text(move || {
                                let addr = proxy_addr.get();
                                language.get().resolve().fmt_proxy_status(addr.as_deref())
                            })
                            .text_size(px(Type::CAPTION))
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
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    view().flex_1().min_w(px(160.0)).child(
                        text(move || {
                            let s = cache_stats.get();
                            language
                                .get()
                                .resolve()
                                .fmt_cache_stats(s.entries, s.hits, s.misses)
                        })
                        .text_size(px(Type::LABEL))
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
                                    .text_size(px(Type::CAPTION))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(Palette::TEXT_SECONDARY),
                            )
                            .child(copy_action_button(
                                move || SharedString::from(language.get().resolve().btn_copy()),
                                move || SharedString::from(language.get().resolve().btn_copied()),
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
                        .font_family(FONT_MONO)
                        .text_size(px(Type::CAPTION))
                        .line_height(px(Leading::MONO))
                        .text_color(Palette::TEXT_PRIMARY),
                    )
            },
        ))
        .child(when(
            move || has_proxy_cmd,
            move || {
                let copy = copy_proxy_cmd_ctrl.clone();
                let cmd = proxy_cmd_ctrl.clone();
                tone_tile()
                    .gap_2()
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                text(move || language.get().resolve().system_proxy_cmd_label())
                                    .text_size(px(Type::CAPTION))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(Palette::TEXT_SECONDARY),
                            )
                            .child(copy_action_button(
                                move || SharedString::from(language.get().resolve().btn_copy()),
                                move || SharedString::from(language.get().resolve().btn_copied()),
                                "Copy System Proxy Command",
                                false,
                                accent,
                                move || copy.copy_system_proxy_command(),
                            )),
                    )
                    .child(
                        text(move || {
                            cmd.system_proxy_command()
                                .map_or_else(String::new, |(_, c)| c)
                        })
                        .font_family(FONT_MONO)
                        .text_size(px(Type::CAPTION))
                        .line_height(px(Leading::MONO))
                        .text_color(Palette::TEXT_PRIMARY),
                    )
            },
        ))
}

/// GitHub subscription smart-acceleration selector (`Auto / jsDelivr / GHProxy / Custom / Direct`)
/// & custom HTTPS mirror configuration card.
pub(super) fn github_acceleration_card(ctrl: AppController) -> View {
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
                pill_choice_button(
                    move || {
                        SharedString::from(
                            language.get().resolve().github_mirror_mode_label(choice),
                        )
                    },
                    format!("GitHub mirror {}", choice.a11y_key()),
                    move || mode_sig.get() == choice,
                    accent,
                    move || pick_ctrl.select_github_mirror_mode(choice),
                )
            }),
        ))
        .child(
            view()
                .gap_1()
                .child(
                    text(move || language.get().resolve().custom_mirror_label())
                        .text_size(px(Type::CAPTION))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(Palette::TEXT_SECONDARY),
                )
                .child(input_action_row(
                    text_input(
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
                    ),
                    action_button(
                        move || SharedString::from(language.get().resolve().btn_save()),
                        "Save Custom GitHub Mirror",
                        false,
                        accent,
                        move || apply_ctrl.apply_custom_github_mirror(),
                    ),
                ))
                .child(inline_field_error(mirror_err)),
        )
        .child(
            text(move || language.get().resolve().github_accel_hint(mode_sig.get()))
                .max_w(px(PROSE_MAX_WIDTH))
                .text_size(px(Type::CAPTION))
                .line_height(px(Leading::CAPTION))
                .text_pretty()
                .text_color(Palette::TEXT_MUTED),
        )
}
