//! General Settings cards: appearance & accent picker, language selector,
//! packaged updater card, and defaults reset card.

use nsh_base::button;
use nsh_core::prelude::*;

#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    target_os = "linux",
    target_os = "android"
))]
use crate::state::{APP_VERSION, GITHUB_REPO};
#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    target_os = "linux",
    target_os = "android"
))]
use crate::ui::icons::ICON_REFRESH;
#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    target_os = "linux",
    target_os = "android"
))]
use crate::ui::theme::{Leading, action_button, badge, tonal_action_button};
use crate::{
    i18n::AppLanguage,
    state::{AppAppearance, AppController, ThemeAccent},
    ui::{
        icons::{ICON_CHECK, ICON_DEVICE, ICON_GLOBE, ICON_MOON, ICON_PALETTE, ICON_SUN, glyph},
        motion::{DURATION_FEEDBACK_MS, reveal_on_mount},
        theme::{
            Palette, SegmentPos, Type, card, card_header, card_header_accent, connected_segment,
            divider, pill_choice_button,
        },
    },
};

/// Combined Appearance, Accent Seed Picker, and Language selector in one cohesive card.
pub(super) fn appearance_and_language_card(ctrl: AppController) -> View {
    let appearance = ctrl.appearance;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let appearance_ctrl = ctrl.clone();
    let accent_ctrl = ctrl.clone();
    let lang_ctrl = ctrl;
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
        .child(card_header_accent(
            ICON_PALETTE,
            move || SharedString::from(language.get().resolve().appearance_theme_title()),
            accent,
        ))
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
                        .text_size(px(Type::LABEL))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(Palette::TEXT_MUTED),
                )
                .child(view().flex_row().flex_wrap().gap_2().children(
                    ThemeAccent::ALL.into_iter().map(move |seed| {
                        let set_ctrl = accent_ctrl.clone();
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
                                    Palette::TONE_BORDER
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
                                    .w(px(20.0))
                                    .h(px(20.0))
                                    .rounded_full()
                                    .bg(tokens.swatch)
                                    .bg_linear_to_br()
                                    .gradient_from(tokens.primary)
                                    .gradient_to(tokens.aurora_glow)
                                    .border_1()
                                    .border_color(move || {
                                        if accent.get() == seed {
                                            Palette::CARD
                                        } else {
                                            AdaptiveColor::TRANSPARENT
                                        }
                                    })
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
                                    .text_size(px(Type::LABEL))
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
        .child(divider())
        .child(
            view()
                .gap_2()
                .child(card_header(ICON_GLOBE, move || {
                    SharedString::from(language.get().resolve().language_card_title())
                }))
                .child(view().flex_row().flex_wrap().gap_2().children(
                    AppLanguage::ALL.into_iter().map(move |choice| {
                        let set_ctrl = lang_ctrl.clone();
                        pill_choice_button(
                            move || {
                                let resolved = language.get().resolve();
                                SharedString::from(choice.chip_label(resolved))
                            },
                            format!("Language {}", choice.a11y_key()),
                            move || language.get() == choice,
                            accent,
                            move || set_ctrl.select_language(choice),
                        )
                    }),
                )),
        )
}

#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    target_os = "linux",
    target_os = "android"
))]
pub(super) fn updates_card(ctrl: AppController) -> impl IntoElement {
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
                        .child(card_header_accent(
                            ICON_REFRESH,
                            move || {
                                SharedString::from(language.get().resolve().updates_card_title())
                            },
                            accent,
                        ))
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
                                    Palette::ALLOWED
                                } else {
                                    Palette::TEXT_SECONDARY
                                }
                            },
                            move || {
                                if available.get().is_some() {
                                    Palette::ALLOWED_SOFT
                                } else {
                                    Palette::SURFACE_ALT
                                }
                            },
                        )),
                )
                .child(when(
                    move || available.get().is_some(),
                    move || {
                        text(move || {
                            language
                                .get()
                                .resolve()
                                .fmt_updates_card_desc(APP_VERSION, GITHUB_REPO)
                        })
                        .text_size(px(Type::CAPTION))
                        .line_height(px(Leading::CAPTION))
                        .text_pretty()
                        .text_color(Palette::TEXT_MUTED)
                    },
                )),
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
                .child(tonal_action_button(
                    move || SharedString::from(language.get().resolve().btn_github_releases()),
                    "Open GitHub Releases",
                    accent,
                    move || open_ctrl.open_github_releases(),
                )),
        )
}
