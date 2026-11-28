//! Floating Top-Center Toast overlay and compliance/confirmation modals.
//!
//! Built natively on `nsh_core`:
//! - **Toast**: 40pt tall, 16pt continuous squircle, concentric 8pt/10pt inner radii,
//!   enter/leave/sheen/morph-in-place motion, countdown ring, hover/focus pause, polite SR.
//! - **Privacy & Data-Handling Disclosure modal**: explicit Guideline 5.4 consent gate before
//!   activating local VPN/proxy filtering.
//! - **Deep-Link Confirmation modal**: explicit user approval before mutating or sensitive
//!   `adshield://` URL actions run.

use std::{cell::Cell, rc::Rc, time::Duration};

use nsh_base::button;
use nsh_core::{LiveRegion, TouchEvent, TouchPhase, element::ImageSrc, prelude::*};

use crate::{
    state::{AppController, OPEN_SOURCE_NOTICES_TEXT, PendingDeepLink, ToastItem, ToastKind},
    ui::{
        icons::{
            ICON_CHECK, ICON_CLOSE, ICON_LOCK, ICON_RULE_LIST, ICON_SHIELD, ICON_SPINNER, glyph,
        },
        motion::{
            DURATION_FEEDBACK_MS, EASE_OUT_EXPO, control_spring, reveal_on_mount,
            sync_spin_animation, toast_enter_spring,
        },
        theme::{
            Palette, action_button, card, sheen_color, toast_border, toast_shadows, tone_tile,
        },
    },
};

/// Global overlay host mounted once at the application root (`src/lib.rs`).
pub fn feedback_overlay(ctrl: AppController) -> impl IntoElement {
    let header_bottom = ctrl.header_bottom_y;
    let esc_ctrl = ctrl.clone();
    let check_ctrl = ctrl.clone();
    let consent_ctrl = ctrl.clone();
    let mitm_wizard_ctrl = ctrl.clone();
    let notices_ctrl = ctrl.clone();
    let deep_link_ctrl = ctrl.clone();
    let has_any = move || {
        check_ctrl.active_toast.get().is_some()
            || check_ctrl.show_privacy_consent_modal.get()
            || check_ctrl.show_https_mitm_wizard_modal.get()
            || check_ctrl.show_open_source_notices_modal.get()
            || check_ctrl.pending_deep_link.get().is_some()
    };

    view()
        .absolute()
        .inset_0()
        .z_index(40)
        .pointer_events(PointerEvents::BoxNone)
        // Top-center Toast slot positioned strictly below status bar / Dynamic Island + top header.
        .child(
            view()
                .absolute()
                .left_0()
                .right_0()
                .px_3()
                .items_center()
                .pointer_events(PointerEvents::BoxNone)
                .style_with(move |s| {
                    let top_inset = safe_area().top.0;
                    s.top(px(top_inset + header_bottom.get() + 8.0))
                })
                .child(toast_host(ctrl)),
        )
        // Explicit Guideline 5.4 Privacy & Data-Handling Disclosure modal (Layer 1).
        .child(privacy_consent_modal(consent_ctrl))
        // Separate Layer 2 HTTPS MITM Risk & Local CA Confirmation Wizard modal.
        .child(https_mitm_wizard_modal(mitm_wizard_ctrl))
        // Scrollable in-app Open-Source Licenses & Third-Party Notices viewer.
        .child(open_source_notices_modal(notices_ctrl))
        // Explicit confirmation modal for sensitive/mutating `adshield://`, `abp:`, `sdns://` deep links.
        .child(deep_link_confirm_modal(deep_link_ctrl))
        // Escape / Android Back key dismisses the top-most modal or active toast without stealing focus.
        .child(when(has_any, move || {
            let cancel_ctrl = esc_ctrl.clone();
            overlay()
                .size_0()
                .pointer_events(PointerEvents::None)
                .focusable(false)
                .on_cancel(move || {
                    if cancel_ctrl.pending_deep_link.get_untracked().is_some() {
                        cancel_ctrl.cancel_pending_deep_link();
                    } else if cancel_ctrl.show_https_mitm_wizard_modal.get_untracked() {
                        cancel_ctrl.cancel_https_mitm_wizard();
                    } else if cancel_ctrl.show_open_source_notices_modal.get_untracked() {
                        cancel_ctrl.close_open_source_notices();
                    } else if cancel_ctrl.show_privacy_consent_modal.get_untracked() {
                        cancel_ctrl.cancel_privacy_consent();
                    } else {
                        cancel_ctrl.dismiss_toast();
                    }
                })
        }))
}

fn privacy_consent_modal(ctrl: AppController) -> impl IntoElement {
    let show = ctrl.show_privacy_consent_modal;
    let accepted = ctrl.privacy_consent_accepted;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let agree_ctrl = ctrl.clone();
    let cancel_ctrl = ctrl.clone();
    let close_ctrl = ctrl;

    when(
        move || show.get(),
        move || {
            let agree = agree_ctrl.clone();
            let cancel = cancel_ctrl.clone();
            let close = close_ctrl.clone();
            let (op, ty) = reveal_on_mount(10.0, 180.0);

            view()
                .test_id("privacy-consent-modal")
                .absolute()
                .inset_0()
                .z_index(50)
                .bg(AdaptiveColor::new(
                    hsla(0.0, 0.0, 0.0, 0.52),
                    hsla(0.0, 0.0, 0.0, 0.72),
                ))
                .items_center()
                .justify_center()
                .p_4()
                .pointer_events(PointerEvents::Auto)
                .child(
                    card()
                        .w_full()
                        .max_w(px(460.0))
                        .max_h(px(620.0))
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
                                        .rounded(px(10.0))
                                        .border_curve(BorderCurve::Continuous)
                                        .bg(move || accent.get().tokens().soft)
                                        .items_center()
                                        .justify_center()
                                        .flex_shrink_0()
                                        .child(glyph(ICON_LOCK, 16.0, move || {
                                            accent.get().tokens().primary
                                        })),
                                )
                                .child(
                                    view().flex_1().min_w(px(0.0)).child(
                                        text(move || {
                                            language.get().resolve().privacy_consent_title()
                                        })
                                        .text_size(px(16.0))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(Palette::TEXT_PRIMARY),
                                    ),
                                ),
                        )
                        .child(
                            scroll().flex_shrink(1.0).child(
                                view()
                                    .gap_2()
                                    .child(
                                        text(move || {
                                            language.get().resolve().privacy_consent_intro()
                                        })
                                        .text_size(px(13.0))
                                        .text_color(Palette::TEXT_SECONDARY),
                                    )
                                    .child(consent_bullet(move || {
                                        SharedString::from(
                                            language.get().resolve().privacy_consent_bullet_local(),
                                        )
                                    }))
                                    .child(consent_bullet(move || {
                                        SharedString::from(
                                            language
                                                .get()
                                                .resolve()
                                                .privacy_consent_bullet_zero_data(),
                                        )
                                    }))
                                    .child(consent_bullet(move || {
                                        SharedString::from(
                                            language
                                                .get()
                                                .resolve()
                                                .privacy_consent_bullet_upstream(),
                                        )
                                    }))
                                    .child(consent_bullet(move || {
                                        SharedString::from(
                                            language
                                                .get()
                                                .resolve()
                                                .privacy_consent_bullet_control(),
                                        )
                                    })),
                            ),
                        )
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .justify_end()
                                .flex_wrap()
                                .gap_2()
                                .pt_1()
                                .child(when(
                                    move || !accepted.get(),
                                    move || {
                                        let c = cancel.clone();
                                        let a = agree.clone();
                                        view()
                                            .flex_row()
                                            .items_center()
                                            .flex_wrap()
                                            .gap_2()
                                            .child(action_button(
                                                move || {
                                                    SharedString::from(
                                                        language.get().resolve().btn_cancel(),
                                                    )
                                                },
                                                "Cancel Privacy Consent",
                                                false,
                                                accent,
                                                move || c.cancel_privacy_consent(),
                                            ))
                                            .child(action_button(
                                                move || {
                                                    SharedString::from(
                                                        language
                                                            .get()
                                                            .resolve()
                                                            .btn_agree_and_enable(),
                                                    )
                                                },
                                                "Agree & Enable",
                                                true,
                                                accent,
                                                move || a.accept_privacy_consent_and_enable(),
                                            ))
                                    },
                                ))
                                .child(when(
                                    move || accepted.get(),
                                    move || {
                                        let cl = close.clone();
                                        action_button(
                                            move || {
                                                SharedString::from(
                                                    language.get().resolve().btn_close(),
                                                )
                                            },
                                            "Close Privacy Disclosure",
                                            true,
                                            accent,
                                            move || cl.cancel_privacy_consent(),
                                        )
                                    },
                                )),
                        ),
                )
        },
    )
}

fn consent_bullet(copy: impl IntoReactive<SharedString>) -> View {
    tone_tile()
        .px_3()
        .py_2()
        .flex_row()
        .items_start()
        .gap_2()
        .child(
            view()
                .pt(px(3.0))
                .flex_shrink_0()
                .child(glyph(ICON_CHECK, 12.0, Palette::ALLOWED)),
        )
        .child(
            view().flex_1().min_w(px(0.0)).child(
                text(copy)
                    .text_size(px(12.0))
                    .text_color(Palette::TEXT_PRIMARY),
            ),
        )
}

fn https_mitm_wizard_modal(ctrl: AppController) -> impl IntoElement {
    let show = ctrl.show_https_mitm_wizard_modal;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let confirm_ctrl = ctrl.clone();
    let cancel_ctrl = ctrl;

    when(
        move || show.get(),
        move || {
            let confirm = confirm_ctrl.clone();
            let cancel = cancel_ctrl.clone();
            let (op, ty) = reveal_on_mount(10.0, 180.0);

            view()
                .test_id("https-mitm-wizard-modal")
                .absolute()
                .inset_0()
                .z_index(54)
                .bg(AdaptiveColor::new(
                    hsla(0.0, 0.0, 0.0, 0.52),
                    hsla(0.0, 0.0, 0.0, 0.72),
                ))
                .items_center()
                .justify_center()
                .p_4()
                .pointer_events(PointerEvents::Auto)
                .child(
                    card()
                        .w_full()
                        .max_w(px(480.0))
                        .max_h(px(620.0))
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
                                        .rounded(px(10.0))
                                        .border_curve(BorderCurve::Continuous)
                                        .bg(Palette::AMBER_SOFT)
                                        .items_center()
                                        .justify_center()
                                        .flex_shrink_0()
                                        .child(glyph(ICON_LOCK, 16.0, Palette::AMBER)),
                                )
                                .child(
                                    view().flex_1().min_w(px(0.0)).child(
                                        text(move || {
                                            language.get().resolve().https_mitm_wizard_title()
                                        })
                                        .text_size(px(16.0))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(Palette::TEXT_PRIMARY),
                                    ),
                                ),
                        )
                        .child(
                            scroll().flex_shrink(1.0).child(
                                view()
                                    .gap_2()
                                    .child(
                                        text(move || {
                                            language.get().resolve().https_mitm_wizard_intro()
                                        })
                                        .text_size(px(13.0))
                                        .text_color(Palette::TEXT_SECONDARY),
                                    )
                                    .child(consent_bullet(move || {
                                        SharedString::from(
                                            language
                                                .get()
                                                .resolve()
                                                .https_mitm_wizard_bullet_local_ca(),
                                        )
                                    }))
                                    .child(consent_bullet(move || {
                                        SharedString::from(
                                            language
                                                .get()
                                                .resolve()
                                                .https_mitm_wizard_bullet_three_layer(),
                                        )
                                    }))
                                    .child(consent_bullet(move || {
                                        SharedString::from(
                                            language
                                                .get()
                                                .resolve()
                                                .https_mitm_wizard_bullet_exclusions(),
                                        )
                                    }))
                                    .child(consent_bullet(move || {
                                        SharedString::from(
                                            language
                                                .get()
                                                .resolve()
                                                .https_mitm_wizard_bullet_revocable(),
                                        )
                                    })),
                            ),
                        )
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .justify_end()
                                .flex_wrap()
                                .gap_2()
                                .pt_1()
                                .child(action_button(
                                    move || {
                                        SharedString::from(language.get().resolve().btn_cancel())
                                    },
                                    "Cancel HTTPS MITM Wizard",
                                    false,
                                    accent,
                                    move || cancel.cancel_https_mitm_wizard(),
                                ))
                                .child(action_button(
                                    move || {
                                        SharedString::from(
                                            language.get().resolve().btn_enable_https_mitm(),
                                        )
                                    },
                                    "Confirm Enable HTTPS Filtering",
                                    true,
                                    accent,
                                    move || confirm.confirm_https_mitm_wizard(),
                                )),
                        ),
                )
        },
    )
}

fn open_source_notices_modal(ctrl: AppController) -> impl IntoElement {
    let show = ctrl.show_open_source_notices_modal;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let close_ctrl = ctrl;

    when(
        move || show.get(),
        move || {
            let close = close_ctrl.clone();
            let (op, ty) = reveal_on_mount(10.0, 180.0);

            view()
                .test_id("open-source-notices-modal")
                .absolute()
                .inset_0()
                .z_index(52)
                .bg(AdaptiveColor::new(
                    hsla(0.0, 0.0, 0.0, 0.52),
                    hsla(0.0, 0.0, 0.0, 0.72),
                ))
                .items_center()
                .justify_center()
                .p_4()
                .pointer_events(PointerEvents::Auto)
                .child(
                    card()
                        .w_full()
                        .max_w(px(540.0))
                        .max_h(px(620.0))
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
                                        .rounded(px(10.0))
                                        .border_curve(BorderCurve::Continuous)
                                        .bg(move || accent.get().tokens().soft)
                                        .items_center()
                                        .justify_center()
                                        .flex_shrink_0()
                                        .child(glyph(ICON_RULE_LIST, 16.0, move || {
                                            accent.get().tokens().primary
                                        })),
                                )
                                .child(
                                    view().flex_1().min_w(px(0.0)).child(
                                        text(move || {
                                            language
                                                .get()
                                                .resolve()
                                                .open_source_notices_modal_title()
                                        })
                                        .text_size(px(16.0))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(Palette::TEXT_PRIMARY),
                                    ),
                                ),
                        )
                        .child(
                            tone_tile().flex_shrink(1.0).bg(Palette::SURFACE_ALT).child(
                                scroll().max_h(px(440.0)).child(
                                    view().min_w(px(0.0)).child(
                                        text(OPEN_SOURCE_NOTICES_TEXT)
                                            .text_size(px(11.0))
                                            .text_color(Palette::TEXT_PRIMARY),
                                    ),
                                ),
                            ),
                        )
                        .child(view().flex_row().items_center().justify_end().pt_1().child(
                            action_button(
                                move || SharedString::from(language.get().resolve().btn_close()),
                                "Close Open-Source Notices",
                                true,
                                accent,
                                move || close.close_open_source_notices(),
                            ),
                        )),
                )
        },
    )
}

fn deep_link_confirm_modal(ctrl: AppController) -> impl IntoElement {
    let pending = ctrl.pending_deep_link;
    let accent = ctrl.accent;
    let language = ctrl.language;
    let confirm_ctrl = ctrl.clone();
    let cancel_ctrl = ctrl;

    when(
        move || pending.get().is_some(),
        move || {
            let confirm = confirm_ctrl.clone();
            let cancel = cancel_ctrl.clone();
            let (op, ty) = reveal_on_mount(10.0, 180.0);

            view()
                .test_id("deep-link-confirm-modal")
                .absolute()
                .inset_0()
                .z_index(55)
                .bg(AdaptiveColor::new(
                    hsla(0.0, 0.0, 0.0, 0.52),
                    hsla(0.0, 0.0, 0.0, 0.72),
                ))
                .items_center()
                .justify_center()
                .p_4()
                .pointer_events(PointerEvents::Auto)
                .child(
                    card()
                        .w_full()
                        .max_w(px(440.0))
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
                                        .rounded(px(10.0))
                                        .border_curve(BorderCurve::Continuous)
                                        .bg(move || accent.get().tokens().soft)
                                        .items_center()
                                        .justify_center()
                                        .flex_shrink_0()
                                        .child(glyph(ICON_SHIELD, 16.0, move || {
                                            accent.get().tokens().primary
                                        })),
                                )
                                .child(
                                    view().flex_1().min_w(px(0.0)).child(
                                        text(move || {
                                            language.get().resolve().deep_link_confirm_title()
                                        })
                                        .text_size(px(16.0))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(Palette::TEXT_PRIMARY),
                                    ),
                                ),
                        )
                        .child(
                            text(move || {
                                let lang = language.get().resolve();
                                match pending.get() {
                                    Some(PendingDeepLink::ToggleProtection {
                                        currently_enabled,
                                    }) => lang.deep_link_confirm_toggle(currently_enabled),
                                    Some(PendingDeepLink::PauseProtection) => {
                                        lang.deep_link_confirm_pause()
                                    }
                                    Some(PendingDeepLink::ResumeProtection) => {
                                        lang.deep_link_confirm_resume()
                                    }
                                    Some(PendingDeepLink::CheckDomain { .. }) => {
                                        lang.deep_link_confirm_check()
                                    }
                                    Some(PendingDeepLink::AddSubscription { .. }) => {
                                        lang.deep_link_confirm_add_list()
                                    }
                                    Some(PendingDeepLink::ApplyDnsStamp { .. }) => {
                                        lang.deep_link_confirm_sdns()
                                    }
                                    None => "",
                                }
                            })
                            .text_size(px(13.0))
                            .text_color(Palette::TEXT_SECONDARY),
                        )
                        .child(when(
                            move || {
                                matches!(
                                    pending.get(),
                                    Some(
                                        PendingDeepLink::CheckDomain { .. }
                                            | PendingDeepLink::AddSubscription { .. }
                                            | PendingDeepLink::ApplyDnsStamp { .. }
                                    )
                                )
                            },
                            move || {
                                tone_tile()
                                    .gap_1()
                                    .child(
                                        text(move || match pending.get() {
                                            Some(PendingDeepLink::CheckDomain { domain }) => domain,
                                            Some(PendingDeepLink::AddSubscription {
                                                name, ..
                                            }) => name,
                                            Some(PendingDeepLink::ApplyDnsStamp {
                                                summary, ..
                                            }) => summary,
                                            _ => String::new(),
                                        })
                                        .text_size(px(13.0))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(Palette::TEXT_PRIMARY),
                                    )
                                    .child(when(
                                        move || {
                                            matches!(
                                                pending.get(),
                                                Some(
                                                    PendingDeepLink::AddSubscription { .. }
                                                        | PendingDeepLink::ApplyDnsStamp { .. }
                                                )
                                            )
                                        },
                                        move || {
                                            text(move || match pending.get() {
                                                Some(PendingDeepLink::AddSubscription {
                                                    url,
                                                    ..
                                                }) => url,
                                                Some(PendingDeepLink::ApplyDnsStamp {
                                                    stamp,
                                                    ..
                                                }) => stamp,
                                                _ => String::new(),
                                            })
                                            .text_size(px(11.0))
                                            .text_color(Palette::TEXT_MUTED)
                                        },
                                    ))
                            },
                        ))
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .justify_end()
                                .flex_wrap()
                                .gap_2()
                                .pt_1()
                                .child(action_button(
                                    move || {
                                        SharedString::from(language.get().resolve().btn_cancel())
                                    },
                                    "Cancel Deep Link",
                                    false,
                                    accent,
                                    move || cancel.cancel_pending_deep_link(),
                                ))
                                .child(action_button(
                                    move || {
                                        SharedString::from(language.get().resolve().btn_confirm())
                                    },
                                    "Confirm Deep Link",
                                    true,
                                    accent,
                                    move || confirm.confirm_pending_deep_link(),
                                )),
                        ),
                )
        },
    )
}

fn toast_host(ctrl: AppController) -> impl IntoElement {
    let active_toast = ctrl.active_toast;

    when(
        move || active_toast.get().is_some(),
        move || {
            let toast_ctrl = ctrl.clone();
            let accent = ctrl.accent;
            let language = ctrl.language;

            let initial = active_toast.get_untracked().unwrap_or(ToastItem {
                id: 0,
                content_rev: 0,
                message: String::new(),
                kind: ToastKind::Status,
                duration_ms: 3000,
                remaining_ms: 3000,
                exiting: false,
                play_sheen: false,
            });

            // Shell entrance/exit & live finger-tracking animated values (100% GPU transform + opacity on mobile).
            let use_blur = toast_ctrl.platform.is_desktop;
            let shell_tx = animated_value(0.0);
            let shell_ty = animated_value(if reduce_motion() { 0.0 } else { -14.0 });
            let shell_scale = animated_value(if reduce_motion() { 1.0 } else { 0.94 });
            let shell_op = animated_value(0.0);
            let shell_blur = signal(if !use_blur || reduce_motion() {
                0.0
            } else {
                6.0
            });

            // Content morph-in-place animated values (Progress -> Result, Action -> Restored).
            let line_ty = animated_value(0.0);
            let line_op = animated_value(1.0);
            let line_blur = signal(0.0);
            let icon_rot = animated_value(0.0);
            let icon_scale = animated_value(1.0);
            let icon_op = animated_value(1.0);

            // Sheen sweep position & opacity.
            let sheen_x = animated_value(-140.0);
            let sheen_op = animated_value(0.0);

            // Remembers swipe fling vector when dismissed via interactive drag (`None` = standard top exit).
            let swipe_exit_dir: Rc<Cell<Option<(f32, f32)>>> = Rc::new(Cell::new(None));
            let swipe_exit_for_run = swipe_exit_dir.clone();

            let run_enter = move |play_sheen: bool| {
                shell_tx.stop();
                shell_ty.stop();
                shell_scale.stop();
                shell_op.stop();
                shell_tx.set(0.0);
                if reduce_motion() {
                    shell_ty.set(0.0);
                    shell_scale.set(1.0);
                    shell_blur.set(0.0);
                    shell_op.set(0.0);
                    let _ = shell_op.timing(1.0, 120.0, Easing::EaseOut);
                    return;
                }
                shell_ty.set(-14.0);
                shell_scale.set(0.94);
                shell_op.set(0.0);
                shell_blur.set(0.0);
                let _ = shell_ty.spring(0.0, toast_enter_spring());
                let _ = shell_scale.spring(1.0, toast_enter_spring());
                let _ = shell_op.timing(1.0, 180.0, EASE_OUT_EXPO);

                if play_sheen {
                    trigger_sheen(sheen_x, sheen_op);
                }
            };

            let run_exit = move || {
                let fling = swipe_exit_for_run.replace(None);
                if reduce_motion() {
                    let _ = shell_op.timing(0.0, 120.0, Easing::EaseOut);
                    return;
                }
                if use_blur {
                    shell_blur.set(4.0);
                }
                match fling {
                    Some((fx, fy)) => {
                        let _ = Animation::parallel([
                            Animation::timing(&shell_tx, fx, Timing::new(160.0, EASE_OUT_EXPO)),
                            Animation::timing(&shell_ty, fy, Timing::new(160.0, EASE_OUT_EXPO)),
                            Animation::timing(&shell_op, 0.0, Timing::new(150.0, Easing::EaseOut)),
                        ])
                        .start();
                    }
                    None => {
                        let _ = Animation::parallel([
                            Animation::timing(&shell_ty, -8.0, Timing::new(170.0, Easing::EaseIn)),
                            Animation::timing(
                                &shell_scale,
                                0.96,
                                Timing::new(170.0, Easing::EaseIn),
                            ),
                            Animation::timing(&shell_op, 0.0, Timing::new(160.0, Easing::EaseIn)),
                        ])
                        .start();
                    }
                }
            };

            let run_morph = move |play_sheen: bool| {
                if reduce_motion() {
                    line_ty.set(0.0);
                    line_blur.set(0.0);
                    icon_rot.set(0.0);
                    icon_scale.set(1.0);
                    line_op.set(0.45);
                    icon_op.set(0.45);
                    let _ = Animation::parallel([
                        Animation::timing(&line_op, 1.0, Timing::new(120.0, Easing::EaseOut)),
                        Animation::timing(&icon_op, 1.0, Timing::new(120.0, Easing::EaseOut)),
                    ])
                    .start();
                    return;
                }
                if use_blur {
                    line_blur.set(3.0);
                }
                let _ = Animation::parallel([
                    Animation::timing(&line_ty, -5.0, Timing::new(110.0, Easing::EaseIn)),
                    Animation::timing(&line_op, 0.0, Timing::new(110.0, Easing::EaseIn)),
                ])
                .start();

                icon_scale.set(0.65);
                icon_rot.set(-28.0);
                icon_op.set(0.0);
                let _ = icon_rot.timing(0.0, 220.0, EASE_OUT_EXPO);
                let _ = icon_scale.spring(1.0, control_spring());
                let _ = icon_op.timing(1.0, 180.0, Easing::EaseOut);

                drop(set_timeout(Duration::from_millis(80), move || {
                    line_ty.set(5.0);
                    line_blur.set(0.0);
                    let _ = Animation::parallel([
                        Animation::timing(&line_ty, 0.0, Timing::new(220.0, EASE_OUT_EXPO)),
                        Animation::timing(&line_op, 1.0, Timing::new(200.0, Easing::EaseOut)),
                    ])
                    .start();
                }));

                if play_sheen {
                    trigger_sheen(sheen_x, sheen_op);
                }
            };

            // Initial mount enter + polite screen-reader announcement.
            run_enter(initial.play_sheen);
            announce_for_accessibility(initial.message.clone());

            let prev_id = Cell::new(initial.id);
            let prev_rev = Cell::new(initial.content_rev);
            let prev_exiting = Cell::new(initial.exiting);

            effect(move || {
                let Some(t) = active_toast.get() else {
                    return;
                };
                let id_changed = prev_id.replace(t.id) != t.id;
                let rev_changed = prev_rev.replace(t.content_rev) != t.content_rev;
                let now_exiting = t.exiting;
                let was_exiting = prev_exiting.replace(now_exiting);

                if id_changed {
                    run_enter(t.play_sheen);
                    announce_for_accessibility(t.message);
                } else if rev_changed {
                    run_morph(t.play_sheen);
                    announce_for_accessibility(t.message);
                }
                if now_exiting && !was_exiting {
                    run_exit();
                }
            });

            // Touch swipe-to-dismiss & tap-to-dismiss tracking (vertical up, horizontal swipe, or tap on Status/Restored).
            // Record the toast `(id, content_rev)` on TouchPhase::Start so tapping an Action button
            // (e.g. Undo) that morphs into `Restored` never bubble-dismisses the new confirmation!
            let touch_start_y = Rc::new(Cell::new(None::<f32>));
            let touch_start_x = Rc::new(Cell::new(None::<f32>));
            let touch_moved = Rc::new(Cell::new(false));
            let touch_tap_target = Rc::new(Cell::new(None::<(u64, u64)>));
            let ts_y_for_touch = touch_start_y.clone();
            let ts_x_for_touch = touch_start_x.clone();
            let tm_for_touch = touch_moved.clone();
            let tt_for_touch = touch_tap_target.clone();
            let swipe_ctrl = toast_ctrl.clone();
            let tap_ctrl = toast_ctrl.clone();
            let swipe_exit_for_touch = swipe_exit_dir;

            let supports_hover = toast_ctrl.platform.is_desktop || toast_ctrl.platform.is_web;
            let hover_enter_ctrl = toast_ctrl.clone();
            let hover_leave_ctrl = toast_ctrl.clone();
            let focus_in_ctrl = toast_ctrl.clone();
            let focus_out_ctrl = toast_ctrl.clone();
            let trigger_ctrl = toast_ctrl.clone();
            let close_ctrl = toast_ctrl.clone();
            let status_close_ctrl = toast_ctrl.clone();

            let toast_ref = element_ref();
            toast_ref.on_focus_in(move || focus_in_ctrl.set_toast_focused(true));
            toast_ref.on_focus_out(move || focus_out_ctrl.set_toast_focused(false));

            view()
                .test_id("active-toast")
                .element_ref(&toast_ref)
                .role(AccessibilityRole::Summary)
                .accessibility_live_region(move || LiveRegion::Polite)
                .optional_label(move || active_toast.get().map(|t| SharedString::from(t.message)))
                .pointer_events(PointerEvents::Auto)
                .on_mouse_enter(move |_: &MouseEvent| {
                    if supports_hover {
                        hover_enter_ctrl.set_toast_hovered(true);
                    }
                })
                .on_mouse_leave(move |_: &MouseEvent| {
                    if supports_hover {
                        hover_leave_ctrl.set_toast_hovered(false);
                    }
                })
                .on_touch(move |e: &TouchEvent| match e.phase {
                    TouchPhase::Start => {
                        if let Some(pt) = e.points.first() {
                            ts_y_for_touch.set(Some(pt.page.y.0));
                            ts_x_for_touch.set(Some(pt.page.x.0));
                            tm_for_touch.set(false);
                            let tap_target = tap_ctrl.active_toast.get_untracked().and_then(|t| {
                                matches!(t.kind, ToastKind::Status | ToastKind::Restored)
                                    .then_some((t.id, t.content_rev))
                            });
                            tt_for_touch.set(tap_target);
                        }
                    }
                    TouchPhase::Move => {
                        if let (Some(sy), Some(sx), Some(pt)) =
                            (ts_y_for_touch.get(), ts_x_for_touch.get(), e.points.first())
                        {
                            let dy = pt.page.y.0 - sy;
                            let dx = pt.page.x.0 - sx;
                            let abs_dx = dx.abs();
                            let abs_dy = dy.abs();
                            if abs_dy > 8.0 || abs_dx > 8.0 {
                                tm_for_touch.set(true);
                            }

                            // Interactive 1:1 finger-tracking drag (with downward rubber-band) on touch devices.
                            if !reduce_motion() && tm_for_touch.get() {
                                if abs_dx > abs_dy {
                                    let clamped_x = dx.clamp(-110.0, 110.0);
                                    shell_tx.set(clamped_x);
                                    shell_ty.set(0.0);
                                    let progress = (abs_dx / 72.0).clamp(0.0, 1.0);
                                    shell_op.set(1.0 - progress * 0.48);
                                } else {
                                    let tracked_y = if dy < 0.0 {
                                        dy.clamp(-54.0, 0.0)
                                    } else {
                                        // Soft downward rubber-band resistance.
                                        (dy * 0.22).min(14.0)
                                    };
                                    shell_tx.set(0.0);
                                    shell_ty.set(tracked_y);
                                    let progress = ((-dy).max(0.0) / 40.0).clamp(0.0, 1.0);
                                    shell_op.set(1.0 - progress * 0.45);
                                }
                            }

                            if dy < -26.0 || abs_dx > 48.0 {
                                let fling = if abs_dx > abs_dy {
                                    (if dx >= 0.0 { 96.0 } else { -96.0 }, 0.0)
                                } else {
                                    (0.0, -32.0)
                                };
                                swipe_exit_for_touch.set(Some(fling));
                                ts_y_for_touch.set(None);
                                ts_x_for_touch.set(None);
                                tm_for_touch.set(true);
                                tt_for_touch.set(None);
                                swipe_ctrl.dismiss_toast();
                            }
                        }
                    }
                    TouchPhase::End => {
                        let was_tracking = ts_y_for_touch.get().is_some();
                        let was_moved = tm_for_touch.get();
                        let was_tap = was_tracking && !was_moved;
                        let started_target = tt_for_touch.replace(None);
                        ts_y_for_touch.set(None);
                        ts_x_for_touch.set(None);
                        tm_for_touch.set(false);
                        if was_tap
                            && let Some((tid, rev)) = started_target
                            && tap_ctrl.active_toast.get_untracked().is_some_and(|t| {
                                t.id == tid
                                    && t.content_rev == rev
                                    && matches!(t.kind, ToastKind::Status | ToastKind::Restored)
                            })
                        {
                            tap_ctrl.dismiss_toast();
                        } else if was_tracking && was_moved {
                            // Released before dismiss threshold: spring cleanly back to rest.
                            if reduce_motion() {
                                shell_tx.set(0.0);
                                shell_ty.set(0.0);
                                shell_op.set(1.0);
                            } else {
                                let _ = shell_tx.spring(0.0, control_spring());
                                let _ = shell_ty.spring(0.0, control_spring());
                                let _ = shell_op.timing(1.0, 150.0, Easing::EaseOut);
                            }
                        }
                    }
                    TouchPhase::Cancel => {
                        let was_moved = tm_for_touch.get();
                        ts_y_for_touch.set(None);
                        ts_x_for_touch.set(None);
                        tm_for_touch.set(false);
                        tt_for_touch.set(None);
                        if was_moved {
                            if reduce_motion() {
                                shell_tx.set(0.0);
                                shell_ty.set(0.0);
                                shell_op.set(1.0);
                            } else {
                                let _ = shell_tx.spring(0.0, control_spring());
                                let _ = shell_ty.spring(0.0, control_spring());
                                let _ = shell_op.timing(1.0, 150.0, Easing::EaseOut);
                            }
                        }
                    }
                })
                .relative()
                .overflow_hidden()
                .h(px(40.0))
                .style_with(move |s| {
                    let max_w = (window().width.0 - 24.0).clamp(200.0, 560.0);
                    s.max_w(px(max_w))
                })
                .rounded(px(16.0))
                .border_curve(BorderCurve::Continuous)
                .border_1()
                .border_color(toast_border())
                .bg_linear_to_b()
                .gradient_from(Palette::TOAST_TOP)
                .gradient_to(Palette::TOAST_BOTTOM)
                .shadow(toast_shadows())
                .pl(px(8.0))
                .pr(px(6.0))
                .flex_row()
                .items_center()
                .gap(px(8.0))
                .style_with(move |s| {
                    let b = shell_blur.get();
                    if b > 0.05 { s.blur(px(b)) } else { s }
                })
                .transition_colors()
                .duration(DURATION_FEEDBACK_MS)
                .bind_translate_x(&shell_tx)
                .bind_translate_y(&shell_ty)
                .bind_scale(&shell_scale)
                .bind_opacity(&shell_op)
                // Optional sheen highlight band (900ms EaseOut)
                .child(
                    view()
                        .absolute()
                        .top_0()
                        .bottom_0()
                        .w(px(72.0))
                        .pointer_events(PointerEvents::None)
                        .bg(sheen_color())
                        .bind_translate_x(&sheen_x)
                        .bind_opacity(&sheen_op),
                )
                // Leading 24x24 icon tile (8pt continuous corner)
                .child(
                    view()
                        .w(px(24.0))
                        .h(px(24.0))
                        .flex_shrink_0()
                        .items_center()
                        .justify_center()
                        .bind_rotate(&icon_rot)
                        .bind_scale(&icon_scale)
                        .bind_opacity(&icon_op)
                        .child(when(
                            move || {
                                active_toast.get().is_some_and(|t| {
                                    matches!(t.kind, ToastKind::Status | ToastKind::Restored)
                                })
                            },
                            move || {
                                view()
                                    .w(px(24.0))
                                    .h(px(24.0))
                                    .rounded(px(8.0))
                                    .border_curve(BorderCurve::Continuous)
                                    .bg(move || accent.get().tokens().soft)
                                    .items_center()
                                    .justify_center()
                                    .child(glyph(ICON_CHECK, 14.0, move || {
                                        accent.get().tokens().primary
                                    }))
                            },
                        ))
                        .child(when(
                            move || {
                                active_toast
                                    .get()
                                    .is_some_and(|t| matches!(t.kind, ToastKind::Progress))
                            },
                            move || {
                                view()
                                    .w(px(24.0))
                                    .h(px(24.0))
                                    .items_center()
                                    .justify_center()
                                    .child(
                                        glyph(ICON_SPINNER, 18.0, move || {
                                            accent.get().tokens().primary
                                        })
                                        .animation(sync_spin_animation()),
                                    )
                            },
                        ))
                        .child(when(
                            move || {
                                active_toast
                                    .get()
                                    .is_some_and(|t| matches!(t.kind, ToastKind::Action { .. }))
                            },
                            move || {
                                view()
                                    .relative()
                                    .w(px(24.0))
                                    .h(px(24.0))
                                    .items_center()
                                    .justify_center()
                                    .child(
                                        svg(move || {
                                            let ratio = active_toast.get().map_or(0.0, |t| {
                                                if t.duration_ms == 0 {
                                                    0.0
                                                } else {
                                                    (t.remaining_ms as f32 / t.duration_ms as f32)
                                                        .clamp(0.0, 1.0)
                                                }
                                            });
                                            ImageSrc::svg_markup(&countdown_ring_svg(ratio))
                                        })
                                        .w(px(24.0))
                                        .h(px(24.0))
                                        .text_color(move || accent.get().tokens().primary),
                                    )
                                    .child(
                                        text(move || {
                                            let secs = active_toast.get().map_or(1, |t| {
                                                t.remaining_ms.div_ceil(1000).max(1)
                                            });
                                            format!("{secs}")
                                        })
                                        .text_size(px(10.0))
                                        .font_weight(FontWeight::BOLD)
                                        .tabular_nums()
                                        .text_color(move || accent.get().tokens().primary),
                                    )
                            },
                        )),
                )
                // Message + Action + Close move together as one line during morph
                .child(
                    view()
                        .min_w(px(0.0))
                        .flex_shrink(1.0)
                        .flex_row()
                        .items_center()
                        .gap(px(8.0))
                        .style_with(move |s| {
                            let b = line_blur.get();
                            if b > 0.05 { s.blur(px(b)) } else { s }
                        })
                        .bind_translate_y(&line_ty)
                        .bind_opacity(&line_op)
                        .child(
                            view().min_w(px(0.0)).flex_shrink(1.0).child(
                                text(move || {
                                    active_toast.get().map_or_else(String::new, |t| t.message)
                                })
                                .truncate()
                                .text_size(px(14.0))
                                .line_height(px(20.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(Palette::TEXT_PRIMARY),
                            ),
                        )
                        .child(when(
                            move || {
                                active_toast
                                    .get()
                                    .is_some_and(|t| matches!(t.kind, ToastKind::Action { .. }))
                            },
                            move || {
                                let act_ctrl = trigger_ctrl.clone();
                                let cls_ctrl = close_ctrl.clone();

                                view()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(2.0))
                                    .child(
                                        button()
                                            .accessibility_label(move || {
                                                active_toast.get().and_then(|t| match t.kind {
                                                    ToastKind::Action { action_label, .. } => {
                                                        Some(SharedString::from(action_label))
                                                    }
                                                    _ => None,
                                                })
                                            })
                                            .on_press(move || act_ctrl.trigger_toast_action())
                                            .cursor_pointer()
                                            .h(px(28.0))
                                            .px(px(10.0))
                                            .rounded(px(10.0))
                                            .border_curve(BorderCurve::Continuous)
                                            .items_center()
                                            .justify_center()
                                            .bg(AdaptiveColor::TRANSPARENT)
                                            .transition()
                                            .duration(DURATION_FEEDBACK_MS)
                                            .hover(move |s| {
                                                s.bg(move || accent.get().tokens().soft)
                                            })
                                            .active(|s| s.scale(0.96).opacity(0.84))
                                            .focus_visible(move |s| {
                                                s.ring(px(2.0)).ring_color(move || {
                                                    accent.get().tokens().primary
                                                })
                                            })
                                            .child(
                                                text(move || {
                                                    active_toast.get().map_or_else(
                                                        String::new,
                                                        |t| match t.kind {
                                                            ToastKind::Action {
                                                                action_label,
                                                                ..
                                                            } => action_label,
                                                            _ => String::new(),
                                                        },
                                                    )
                                                })
                                                .text_size(px(13.0))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(move || accent.get().tokens().primary)
                                                .whitespace_nowrap(),
                                            ),
                                    )
                                    .child(
                                        button()
                                            .test_id("toast-dismiss-btn")
                                            .accessibility_label(move || {
                                                Some(SharedString::from(
                                                    language.get().resolve().btn_dismiss(),
                                                ))
                                            })
                                            .on_press(move || cls_ctrl.dismiss_toast())
                                            .cursor_pointer()
                                            .w(px(28.0))
                                            .h(px(28.0))
                                            .rounded(px(10.0))
                                            .border_curve(BorderCurve::Continuous)
                                            .items_center()
                                            .justify_center()
                                            .bg(AdaptiveColor::TRANSPARENT)
                                            .transition()
                                            .duration(DURATION_FEEDBACK_MS)
                                            .hover(|s| s.bg(Palette::TONE))
                                            .active(|s| s.scale(0.94).opacity(0.8))
                                            .focus_visible(move |s| {
                                                s.ring(px(2.0)).ring_color(move || {
                                                    accent.get().tokens().primary
                                                })
                                            })
                                            .child(glyph(ICON_CLOSE, 13.0, Palette::TEXT_MUTED)),
                                    )
                            },
                        ))
                        .child(when(
                            move || {
                                active_toast.get().is_some_and(|t| {
                                    matches!(t.kind, ToastKind::Status | ToastKind::Restored)
                                })
                            },
                            move || {
                                let cls_ctrl = status_close_ctrl.clone();
                                button()
                                    .test_id("toast-dismiss-btn")
                                    .accessibility_label(move || {
                                        Some(SharedString::from(
                                            language.get().resolve().btn_dismiss_toast(),
                                        ))
                                    })
                                    .on_press(move || cls_ctrl.dismiss_toast())
                                    .cursor_pointer()
                                    .w(px(24.0))
                                    .h(px(24.0))
                                    .hit_slop(EdgeInsets::all(px(6.0)))
                                    .rounded(px(8.0))
                                    .border_curve(BorderCurve::Continuous)
                                    .items_center()
                                    .justify_center()
                                    .bg(AdaptiveColor::TRANSPARENT)
                                    .transition()
                                    .duration(DURATION_FEEDBACK_MS)
                                    .hover(|s| s.bg(Palette::TONE))
                                    .active(|s| s.scale(0.92).opacity(0.8))
                                    .focus_visible(move |s| {
                                        s.ring(px(2.0))
                                            .ring_color(move || accent.get().tokens().primary)
                                    })
                                    .child(glyph(ICON_CLOSE, 12.0, Palette::TEXT_MUTED))
                            },
                        )),
                )
        },
    )
}

fn trigger_sheen(sheen_x: AnimatedValue, sheen_op: AnimatedValue) {
    sheen_x.set(-120.0);
    sheen_op.set(0.9);
    let _ = Animation::parallel([
        Animation::timing(&sheen_x, 380.0, Timing::new(900.0, Easing::EaseOut)),
        Animation::timing(&sheen_op, 0.0, Timing::new(900.0, Easing::EaseOut)),
    ])
    .start();
}

fn countdown_ring_svg(ratio: f32) -> String {
    let radius = 9.0_f32;
    let circ = 2.0 * std::f32::consts::PI * radius;
    let dash_offset = circ * (1.0 - ratio.clamp(0.0, 1.0));
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="{radius}" stroke="currentColor" stroke-opacity="0.20" stroke-width="2"/><circle cx="12" cy="12" r="{radius}" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-dasharray="{circ:.2}" stroke-dashoffset="{dash_offset:.2}" transform="rotate(-90 12 12)"/></svg>"##
    )
}
