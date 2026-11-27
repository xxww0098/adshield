//! Floating Top-Center Toast and Top-Right Notification Stack / Bell Inbox.
//!
//! Built natively on `nsh_core` and `nsh_base::toast`:
//! - **Toast**: 40pt tall, 16pt continuous squircle, concentric 8pt/10pt inner radii,
//!   enter/leave/sheen/morph-in-place motion, countdown ring, hover/focus pause, polite SR.
//! - **Notifications**: 344pt wide, 24pt continuous cards with 12pt padding and 12pt concentric
//!   buttons/icons, 3-card stack with 12pt peek, hover/tap spread, macOS-style top-left close,
//!   and persistent bell inbox.

use std::{cell::Cell, rc::Rc, time::Duration};

use nsh_base::{
    SwipeDirection, ToastMotion, ToastStackState, button, toast, toast_stack,
};
use nsh_core::{LiveRegion, TouchEvent, TouchPhase, element::ImageSrc, prelude::*};

use crate::{
    state::{AppController, NotificationItem, NotificationSeverity, ToastItem, ToastKind},
    ui::{
        icons::{
            ICON_ALERT, ICON_CHECK, ICON_CLOSE, ICON_SHIELD, ICON_SPINNER, SCALLOP_8_BG, glyph,
            svg_inline,
        },
        motion::{DURATION_FEEDBACK_MS, DURATION_REDUCED_MS, sync_spin_animation},
        theme::{
            Palette, action_button, badge, notif_front_shadows, notif_list_shadows, sheen_color,
            toast_border, toast_shadows,
        },
    },
};

/// Global overlay host mounted once at the application root (`src/lib.rs`).
pub fn feedback_overlay(ctrl: AppController) -> impl IntoElement {
    let header_bottom = ctrl.header_bottom_y;
    let esc_ctrl = ctrl.clone();
    let has_any = move || {
        ctrl.active_toast.get().is_some()
            || !ctrl.visible_notifications.get().is_empty()
            || ctrl.notif_inbox_open.get()
    };

    view()
        .absolute()
        .inset_0()
        .z_index(40)
        .p_safe_area()
        .pointer_events(PointerEvents::BoxNone)
        // Top-center Toast slot (12pt under the top bar).
        .child(
            view()
                .absolute()
                .left_0()
                .right_0()
                .items_center()
                .pointer_events(PointerEvents::BoxNone)
                .style_with(move |s| s.top(px(header_bottom.get() + 12.0)))
                .child(toast_host(ctrl.clone())),
        )
        // Top-right Notification Stack slot (12pt under the top bar, 344pt max width).
        .child(
            view()
                .absolute()
                .right(px(16.0))
                .pointer_events(PointerEvents::BoxNone)
                .style_with(move |s| {
                    let max_w = (window().width.0 - 32.0).clamp(240.0, 344.0);
                    s.top(px(header_bottom.get() + 12.0)).w(px(max_w))
                })
                .child(notification_stack_host(ctrl.clone())),
        )
        // Escape / Android Back key closes whichever focused/topmost overlay is open without stealing focus.
        .child(when(has_any, move || {
            let cancel_ctrl = esc_ctrl.clone();
            overlay()
                .size_0()
                .pointer_events(PointerEvents::None)
                .focusable(false)
                .on_cancel(move || cancel_ctrl.dismiss_newest_overlay())
        }))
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

            // Shell entrance/exit animated values.
            let shell_ty = animated_value(if reduce_motion() { 0.0 } else { -10.0 });
            let shell_scale = animated_value(if reduce_motion() { 1.0 } else { 0.96 });
            let shell_op = animated_value(0.0);
            let shell_blur = signal(if reduce_motion() { 0.0 } else { 8.0 });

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

            let run_enter = move |play_sheen: bool| {
                if reduce_motion() {
                    shell_ty.set(0.0);
                    shell_scale.set(1.0);
                    shell_blur.set(0.0);
                    shell_op.set(0.0);
                    let _ = shell_op.timing(1.0, 150.0, Easing::EaseOut);
                    return;
                }
                let enter_curve = Easing::Bezier(0.25, 0.1, 0.25, 1.0);
                shell_ty.set(-10.0);
                shell_scale.set(0.96);
                shell_op.set(0.0);
                shell_blur.set(0.0);
                let _ = Animation::parallel([
                    Animation::timing(&shell_ty, 0.0, Timing::new(500.0, enter_curve)),
                    Animation::timing(&shell_scale, 1.0, Timing::new(500.0, enter_curve)),
                    Animation::timing(&shell_op, 1.0, Timing::new(380.0, enter_curve)),
                ])
                .start();

                if play_sheen {
                    trigger_sheen(sheen_x, sheen_op);
                }
            };

            let run_exit = move || {
                if reduce_motion() {
                    let _ = shell_op.timing(0.0, 150.0, Easing::EaseOut);
                    return;
                }
                shell_blur.set(6.0);
                let _ = Animation::parallel([
                    Animation::timing(&shell_ty, -6.0, Timing::new(220.0, Easing::EaseIn)),
                    Animation::timing(&shell_op, 0.0, Timing::new(220.0, Easing::EaseIn)),
                ])
                .start();
            };

            let run_morph = move |play_sheen: bool| {
                    if reduce_motion() {
                        line_ty.set(0.0);
                        line_blur.set(0.0);
                        icon_rot.set(0.0);
                        icon_scale.set(1.0);
                        line_op.set(0.4);
                        icon_op.set(0.4);
                        let _ = Animation::parallel([
                            Animation::timing(&line_op, 1.0, Timing::new(150.0, Easing::EaseOut)),
                            Animation::timing(&icon_op, 1.0, Timing::new(150.0, Easing::EaseOut)),
                        ])
                        .start();
                        return;
                    }
                    // Old line moves 5px up & blurs out in 180ms, then new line blurs in from 5px below over 100..400ms.
                    line_blur.set(4.0);
                    let _ = Animation::parallel([
                        Animation::timing(&line_ty, -5.0, Timing::new(140.0, Easing::EaseIn)),
                        Animation::timing(&line_op, 0.0, Timing::new(140.0, Easing::EaseIn)),
                    ])
                    .start();

                    icon_scale.set(0.5);
                    icon_rot.set(-40.0);
                    icon_op.set(0.0);
                    let morph_curve = Easing::Bezier(0.32, 0.72, 0.0, 1.0);
                    let _ = Animation::parallel([
                        Animation::timing(&icon_rot, 0.0, Timing::new(360.0, morph_curve)),
                        Animation::timing(&icon_scale, 1.0, Timing::new(360.0, morph_curve)),
                        Animation::timing(&icon_op, 1.0, Timing::new(300.0, Easing::EaseOut)),
                    ])
                    .start();

                    drop(set_timeout(Duration::from_millis(100), move || {
                        line_ty.set(5.0);
                        line_blur.set(0.0);
                        let _ = Animation::parallel([
                            Animation::timing(&line_ty, 0.0, Timing::new(300.0, morph_curve)),
                            Animation::timing(&line_op, 1.0, Timing::new(300.0, Easing::EaseOut)),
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

            // Touch swipe-to-dismiss tracking (vertical up or horizontal swipe).
            let touch_start_y = Rc::new(Cell::new(None::<f32>));
            let touch_start_x = Rc::new(Cell::new(None::<f32>));
            let ts_y_for_touch = touch_start_y.clone();
            let ts_x_for_touch = touch_start_x.clone();
            let swipe_ctrl = toast_ctrl.clone();

            let hover_enter_ctrl = toast_ctrl.clone();
            let hover_leave_ctrl = toast_ctrl.clone();
            let focus_in_ctrl = toast_ctrl.clone();
            let focus_out_ctrl = toast_ctrl.clone();
            let trigger_ctrl = toast_ctrl.clone();
            let close_ctrl = toast_ctrl.clone();

            let toast_ref = element_ref();
            toast_ref.on_focus_in(move || focus_in_ctrl.set_toast_focused(true));
            toast_ref.on_focus_out(move || focus_out_ctrl.set_toast_focused(false));

            view()
                .element_ref(&toast_ref)
                .role(AccessibilityRole::Summary)
                .accessibility_live_region(move || LiveRegion::Polite)
                .optional_label(move || active_toast.get().map(|t| SharedString::from(t.message)))
                .pointer_events(PointerEvents::Auto)
                .on_mouse_enter(move |_: &MouseEvent| hover_enter_ctrl.set_toast_hovered(true))
                .on_mouse_leave(move |_: &MouseEvent| hover_leave_ctrl.set_toast_hovered(false))
                .on_touch(move |e: &TouchEvent| match e.phase {
                    TouchPhase::Start => {
                        if let Some(pt) = e.points.first() {
                            ts_y_for_touch.set(Some(pt.page.y.0));
                            ts_x_for_touch.set(Some(pt.page.x.0));
                        }
                    }
                    TouchPhase::Move => {
                        if let (Some(sy), Some(sx), Some(pt)) =
                            (ts_y_for_touch.get(), ts_x_for_touch.get(), e.points.first())
                        {
                            let dy = pt.page.y.0 - sy;
                            let dx = (pt.page.x.0 - sx).abs();
                            if dy < -28.0 || dx > 48.0 {
                                ts_y_for_touch.set(None);
                                ts_x_for_touch.set(None);
                                swipe_ctrl.dismiss_toast();
                            }
                        }
                    }
                    TouchPhase::End | TouchPhase::Cancel => {
                        ts_y_for_touch.set(None);
                        ts_x_for_touch.set(None);
                    }
                })
                .relative()
                .overflow_hidden()
                .h(px(40.0))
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
                .transition_all()
                .duration(380.0)
                .ease_bezier(0.32, 0.72, 0.0, 1.0)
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
                            text(move || active_toast.get().map_or_else(String::new, |t| t.message))
                                .text_size(px(14.0))
                                .line_height(px(20.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(Palette::TEXT_PRIMARY)
                                .whitespace_nowrap(),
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
                                            .hover(move |s| s.bg(move || accent.get().tokens().soft))
                                            .active(|s| s.scale(0.96).opacity(0.84))
                                            .focus_visible(move |s| {
                                                s.ring(px(2.0))
                                                    .ring_color(move || accent.get().tokens().primary)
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
                                                s.ring(px(2.0))
                                                    .ring_color(move || accent.get().tokens().primary)
                                            })
                                            .child(glyph(ICON_CLOSE, 13.0, Palette::TEXT_MUTED)),
                                    )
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

fn notification_stack_host(ctrl: AppController) -> impl IntoElement {
    let visible = ctrl.visible_notifications;
    let expanded = ctrl.notif_expanded;
    let language = ctrl.language;
    let accent = ctrl.accent;
    let stack_state = ToastStackState::new();

    let expand_ctrl = ctrl.clone();
    let cancel_ctrl = ctrl.clone();
    let clear_ctrl = ctrl.clone();

    let mut motion = ToastMotion::sonner();
    motion.duration = Duration::from_millis(560);
    motion.exit_duration = Duration::from_millis(260);
    motion.collapsed_peek = px(12.0);
    motion.expanded_gap = px(8.0);
    motion.collapsed_scale_step = 0.05;
    motion.collapsed_visible = 3;

    when(
        move || !visible.get().is_empty(),
        move || {
            let exp_ctrl = expand_ctrl.clone();
            let cnl_ctrl = cancel_ctrl.clone();
            let clr_ctrl = clear_ctrl.clone();
            let card_ctrl = ctrl.clone();

            view()
                .gap_2()
                .pointer_events(PointerEvents::BoxNone)
                .child(
                    toast_stack()
                        .motion(motion)
                        .placement(nsh_base::Anchor::TopRight)
                        .state(stack_state)
                        .on_expanded_change(move |is_open: &bool| {
                            exp_ctrl.notif_expanded.set(*is_open);
                        })
                        .on_cancel(move || {
                            cnl_ctrl.dismiss_newest_overlay();
                        })
                        .w_full()
                        .child(each(
                            visible,
                            |(id, _, _)| *id,
                            move |entry_sig, at| {
                                let card_hovered = signal(false);
                                let initial = entry_sig.get_untracked();
                                let item_id = initial.0;
                                let dismiss_ctrl = card_ctrl.clone();
                                let action_ctrl = card_ctrl.clone();
                                let close_btn_ctrl = card_ctrl.clone();
                                let enter_cls = if reduce_motion() {
                                    "opacity-0"
                                } else {
                                    "opacity-0 -translate-y-[56px]"
                                };
                                let exit_cls = if reduce_motion() {
                                    "opacity-0"
                                } else {
                                    "opacity-0 translate-x-[48px]"
                                };

                                toast()
                                    .transition_status(move || entry_sig.get().2)
                                    .starting_class(enter_cls)
                                    .ending_class(exit_cls)
                                    .swipe_direction(Some(SwipeDirection::Right))
                                    .accessibility_label(move || {
                                        let (_, item, _) = entry_sig.get();
                                        Some(SharedString::from(format!(
                                            "{}: {}",
                                            item.title, item.body
                                        )))
                                    })
                                    .on_dismiss_request(move || {
                                        dismiss_ctrl.dismiss_floating_notification(item_id);
                                    })
                                    .relative()
                                    .w_full()
                                    .rounded(px(24.0))
                                    .border_curve(BorderCurve::Continuous)
                                    .bg(Palette::CARD)
                                    .border_1()
                                    .border_color(Palette::CARD_RING)
                                    .p(px(12.0))
                                    .gap_2()
                                    .overflow_hidden()
                                    .transition_all()
                                    .duration(if reduce_motion() { 150.0 } else { 380.0 })
                                    .ease_bezier(0.32, 0.72, 0.0, 1.0)
                                    .style_with(move |s| {
                                        let total = visible.get().len();
                                        let is_front = at.get() + 1 == total;
                                        if expanded.get() {
                                            s.shadow(notif_list_shadows())
                                        } else if is_front {
                                            s.shadow(notif_front_shadows())
                                        } else {
                                            s.max_h(px(116.0)).shadow_none()
                                        }
                                    })
                                    .on_mouse_enter(move |_: &MouseEvent| card_hovered.set(true))
                                    .on_mouse_leave(move |_: &MouseEvent| card_hovered.set(false))
                                    .child(notification_card_body(
                                        entry_sig.get_untracked().1,
                                        action_ctrl.clone(),
                                        accent,
                                    ))
                                    // macOS-style hover close button (24x24, 10pt radius) over top-left corner.
                                    .child(when(
                                        move || card_hovered.get() || expanded.get(),
                                        move || {
                                            let cls_ctrl = close_btn_ctrl.clone();
                                            let (op, _) = crate::ui::motion::reveal_on_mount(
                                                0.0,
                                                DURATION_REDUCED_MS,
                                            );
                                            button()
                                                .accessibility_label(move || {
                                                    Some(SharedString::from(
                                                        language.get().resolve().btn_dismiss(),
                                                    ))
                                                })
                                                .on_press(move || {
                                                    cls_ctrl.dismiss_floating_notification(item_id);
                                                })
                                                .cursor_pointer()
                                                .absolute()
                                                .top(px(6.0))
                                                .left(px(6.0))
                                                .w(px(24.0))
                                                .h(px(24.0))
                                                .rounded(px(10.0))
                                                .border_curve(BorderCurve::Continuous)
                                                .bg(Palette::CARD)
                                                .border_1()
                                                .border_color(Palette::BORDER)
                                                .shadow_xs()
                                                .items_center()
                                                .justify_center()
                                                .bind_opacity(&op)
                                                .hover(|s| s.bg(Palette::TONE))
                                                .active(|s| s.scale(0.92).opacity(0.8))
                                                .focus_visible(move |s| {
                                                    s.ring(px(2.0)).ring_color(move || {
                                                        accent.get().tokens().primary
                                                    })
                                                })
                                                .child(glyph(
                                                    ICON_CLOSE,
                                                    12.0,
                                                    Palette::TEXT_SECONDARY,
                                                ))
                                        },
                                    ))
                            },
                        )),
                )
                // "Clear all" sits under the last card while expanded.
                .child(when(
                    move || expanded.get() && !visible.get().is_empty(),
                    move || {
                        let clr = clr_ctrl.clone();
                        view().flex_row().justify_end().child(
                            button()
                                .accessibility_label(move || {
                                    Some(SharedString::from(
                                        language.get().resolve().btn_clear_all(),
                                    ))
                                })
                                .on_press(move || clr.clear_floating_notifications())
                                .cursor_pointer()
                                .px_3()
                                .py_1()
                                .rounded(px(12.0))
                                .border_curve(BorderCurve::Continuous)
                                .bg(Palette::CARD)
                                .border_1()
                                .border_color(Palette::CARD_RING)
                                .shadow_xs()
                                .hover(|s| s.bg(Palette::CARD_HOVER))
                                .active(|s| s.scale(0.96).opacity(0.84))
                                .child(
                                    text(move || language.get().resolve().btn_clear_all())
                                        .text_size(px(12.0))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(Palette::TEXT_SECONDARY),
                                ),
                        )
                    },
                ))
        },
    )
}

fn notification_card_body(
    item: NotificationItem,
    ctrl: AppController,
    accent: Signal<crate::state::ThemeAccent>,
) -> impl IntoElement {
    let (icon_svg, fg, bg) = match item.severity {
        NotificationSeverity::Error => (ICON_ALERT, Palette::BLOCKED, Palette::BLOCKED_SOFT),
        NotificationSeverity::Warning => (ICON_ALERT, Palette::AMBER, Palette::AMBER_SOFT),
        NotificationSeverity::Success => (ICON_CHECK, Palette::ALLOWED, Palette::ALLOWED_SOFT),
        NotificationSeverity::Info => (ICON_SHIELD, Palette::TEXT_PRIMARY, Palette::TONE),
    };
    let item_id = item.id;

    view()
        .gap_2()
        .child(
            view()
                .flex_row()
                .items_start()
                .gap(px(10.0))
                .child(
                    // 32x32 concentric icon tile (12pt continuous corner)
                    view()
                        .relative()
                        .w(px(32.0))
                        .h(px(32.0))
                        .rounded(px(12.0))
                        .border_curve(BorderCurve::Continuous)
                        .bg(bg)
                        .flex_shrink_0()
                        .items_center()
                        .justify_center()
                        .child(
                            svg_inline(SCALLOP_8_BG)
                                .absolute()
                                .w(px(28.0))
                                .h(px(28.0))
                                .text_color(bg),
                        )
                        .child(glyph(icon_svg, 16.0, fg)),
                )
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .gap(px(2.0))
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .gap_2()
                                .child(
                                    view().flex_1().min_w(px(0.0)).child(
                                        text(item.title)
                                            .text_size(px(14.0))
                                            .line_height(px(20.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(Palette::TEXT_PRIMARY),
                                    ),
                                )
                                .child(
                                    text(item.time_label)
                                        .text_size(px(11.0))
                                        .text_color(Palette::TEXT_MUTED)
                                        .flex_shrink_0(),
                                ),
                        )
                        .child(
                            text(item.body)
                                .text_size(px(13.0))
                                .line_height(px(20.0))
                                .number_of_lines(3u32)
                                .text_color(Palette::TEXT_SECONDARY),
                        ),
                ),
        )
        .children((!item.actions.is_empty()).then(|| {
            let actions = item.actions;
            let btn_ctrl = ctrl.clone();
            view()
                    .flex_row()
                    .justify_end()
                    .gap_2()
                    .children(actions.into_iter().map(move |act| {
                        let act_ctrl = btn_ctrl.clone();
                        let kind = act.kind;
                        let primary = act.primary;
                        let label = act.label.clone();
                        button()
                            .accessibility_label(Some(SharedString::from(label.clone())))
                            .on_press(move || act_ctrl.trigger_notification_action(item_id, kind))
                            .cursor_pointer()
                            .h(px(32.0))
                            .px_3()
                            .rounded(px(12.0))
                            .border_curve(BorderCurve::Continuous)
                            .items_center()
                            .justify_center()
                            .bg(move || {
                                if primary {
                                    accent.get().tokens().primary
                                } else {
                                    Palette::TONE
                                }
                            })
                            .transition()
                            .duration(DURATION_FEEDBACK_MS)
                            .hover(move |s| {
                                if primary {
                                    s.opacity(0.92)
                                } else {
                                    s.bg(Palette::TONE_HOVER)
                                }
                            })
                            .active(|s| s.scale(0.96).opacity(0.84))
                            .focus_visible(move |s| {
                                s.ring(px(2.0))
                                    .ring_color(move || accent.get().tokens().primary)
                            })
                            .child(
                                text(label)
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(move || {
                                        if primary {
                                            accent.get().tokens().on_primary
                                        } else {
                                            Palette::TEXT_PRIMARY
                                        }
                                    }),
                            )
                    }))
        }))
}

/// Bell inbox popover panel anchored to the header Bell button.
pub fn notification_inbox_popover(
    ctrl: AppController,
    bell_ref: ElementRef,
) -> impl IntoElement {
    let open = ctrl.notif_inbox_open;
    let inbox = ctrl.inbox_notifications;
    let language = ctrl.language;
    let accent = ctrl.accent;

    when(
        move || open.get(),
        move || {
            let outside_ctrl = ctrl.clone();
            let cancel_ctrl = ctrl.clone();
            let clear_ctrl = ctrl.clone();
            let row_ctrl = ctrl.clone();

            overlay()
                .anchor(&bell_ref)
                .placement(Placement::Bottom)
                .align(Align::End)
                .offset(px(8.0))
                .margin(px(12.0))
                .on_press_outside(move |_: &Point<Points>| outside_ctrl.close_notif_inbox())
                .on_cancel(move || cancel_ctrl.close_notif_inbox())
                .child(
                    view()
                        .w(px(344.0))
                        .max_h(px(440.0))
                        .rounded(px(24.0))
                        .border_curve(BorderCurve::Continuous)
                        .bg(Palette::CARD)
                        .border_1()
                        .border_color(Palette::CARD_RING)
                        .shadow(notif_front_shadows())
                        .p(px(12.0))
                        .gap_3()
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .px_1()
                                .child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            text(move || {
                                                language.get().resolve().notif_center_title()
                                            })
                                            .text_size(px(15.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(Palette::TEXT_PRIMARY),
                                        )
                                        .child(when(
                                            move || ctrl.unread_notifications.get() > 0,
                                            move || {
                                                badge(
                                                    move || {
                                                        SharedString::from(
                                                            ctrl.unread_notifications
                                                                .get()
                                                                .to_string(),
                                                        )
                                                    },
                                                    move || accent.get().tokens().primary,
                                                    move || accent.get().tokens().soft,
                                                )
                                            },
                                        )),
                                )
                                .child(when(
                                    move || !inbox.get().is_empty(),
                                    move || {
                                        let clr = clear_ctrl.clone();
                                        action_button(
                                            move || {
                                                SharedString::from(
                                                    language.get().resolve().btn_clear_all(),
                                                )
                                            },
                                            "Clear all notifications",
                                            false,
                                            accent,
                                            move || clr.clear_inbox_notifications(),
                                        )
                                    },
                                )),
                        )
                        .child(when(
                            move || inbox.get().is_empty(),
                            move || {
                                view().py_6().items_center().child(
                                    text(move || language.get().resolve().notif_center_empty())
                                        .text_size(px(13.0))
                                        .text_color(Palette::TEXT_MUTED),
                                )
                            },
                        ))
                        .child(when(
                            move || !inbox.get().is_empty(),
                            move || {
                                let list_ctrl = row_ctrl.clone();
                                scroll().max_h(px(360.0)).child(
                                    view().gap_2().child(each(
                                        inbox,
                                        |n: &NotificationItem| n.id,
                                        move |item_sig, _| {
                                            let item = item_sig.get();
                                            let id = item.id;
                                            let dis_ctrl = list_ctrl.clone();
                                            let body_ctrl = list_ctrl.clone();
                                            view()
                                                .relative()
                                                .rounded(px(16.0))
                                                .border_curve(BorderCurve::Continuous)
                                                .bg(Palette::TONE)
                                                .p(px(12.0))
                                                .child(notification_card_body(
                                                    item, body_ctrl, accent,
                                                ))
                                                .child(
                                                    button()
                                                        .accessibility_label(move || {
                                                            Some(SharedString::from(
                                                                language
                                                                    .get()
                                                                    .resolve()
                                                                    .btn_dismiss(),
                                                            ))
                                                        })
                                                        .on_press(move || {
                                                            dis_ctrl.dismiss_inbox_notification(id);
                                                        })
                                                        .cursor_pointer()
                                                        .absolute()
                                                        .top(px(6.0))
                                                        .right(px(6.0))
                                                        .w(px(24.0))
                                                        .h(px(24.0))
                                                        .rounded(px(10.0))
                                                        .border_curve(BorderCurve::Continuous)
                                                        .items_center()
                                                        .justify_center()
                                                        .hover(|s| s.bg(Palette::TONE_HOVER))
                                                        .child(glyph(
                                                            ICON_CLOSE,
                                                            12.0,
                                                            Palette::TEXT_MUTED,
                                                        )),
                                                )
                                        },
                                    )),
                                )
                            },
                        )),
                )
        },
    )
}
