//! AdShield — Open-source all-platform local encrypted DNS & privacy firewall built with NSH + Rust
//! targeting iOS (iPhone/iPad), Android (Phone/Tablet), macOS, Windows, Linux, and Web (WASM).

pub mod control_plane;
pub mod desktop_shell;
pub mod i18n;
pub mod logging;
pub mod mobile_platform;
#[cfg(not(target_arch = "wasm32"))]
mod rule_feed;
pub mod state;
#[cfg(not(target_arch = "wasm32"))]
pub mod system_proxy;
pub mod ui;

use std::{cell::Cell, rc::Rc};

use nsh_core::{
    LayoutAnimation,
    desktop::{WindowAttributes, WindowFrame, WindowMode},
    element::{
        animate_layout,
        desktop::{current_window, window as app_window},
    },
    platform::Lifecycle,
    prelude::*,
};

/// Minimum desktop window content size (in logical points) so compact navigation,
/// the hero status card, and overlays never crush or overlap.
pub const MIN_WINDOW_WIDTH: f32 = 420.0;
pub const MIN_WINDOW_HEIGHT: f32 = 540.0;

use crate::{
    desktop_shell::install_platform_shell,
    state::{AppController, AppTab},
    ui::{
        activity::activity_screen,
        feedback::{modal_overlay, toast_overlay},
        filters::filters_screen,
        motion::adaptive_nav_motion,
        nav::{bottom_nav, desktop_sidebar, top_header},
        protection::protection_screen,
        settings::settings_screen,
        theme::{Palette, is_wide_layout},
    },
};

/// Unit tests and the NSH headless host use process-local application data.
#[cfg(not(target_arch = "wasm32"))]
fn uses_ephemeral_storage() -> bool {
    cfg!(test) || system_proxy::is_headless_fake()
}

/// Exposes the Rust root component to NSH runners (`nsh run`, `nsh test`, `nsh package`).
#[native_module("adshield/native")]
fn native(registry: &mut Registry) {
    // Registration also runs in metadata probes, before a headless host installs its fakes.
    #[cfg(not(target_arch = "wasm32"))]
    crate::logging::install_log_bridge();
    registry.register::<App>();
    #[cfg(not(target_arch = "wasm32"))]
    registry.fake(
        "system_proxy",
        std::sync::Arc::new(crate::system_proxy::HeadlessSystemProxyFake),
    );
}

/// Root AdShield application component rendered natively across all NSH platforms:
/// iOS (UIKit), Android (Android Views), macOS (AppKit), Windows (Win32), Linux (GTK),
/// GPUI, Terminal (TUI), and Web (WASM).
#[component]
pub fn App() -> impl IntoElement {
    crate::logging::init();
    let ctrl = AppController::init();
    install_platform_shell(&ctrl);

    let is_desktop = ctrl.platform.is_desktop;
    let window_open = ctrl.window_open;

    // On mobile/web (no desktop Window wrapper), track OS app lifecycle directly so backgrounding
    // pauses UI timers, releases UI-cloned telemetry snapshots, and syncs the persistent
    // lock-screen / notification-shade status card cleanly.
    if !is_desktop {
        let vis_ctrl = ctrl.clone();
        let prev_lc = Cell::new(Lifecycle::Active);
        effect(move || {
            let lc = lifecycle();
            let prev = prev_lc.replace(lc);
            vis_ctrl.set_ui_visible(lc != Lifecycle::Background);
            if vis_ctrl.is_mobile() {
                if lc != Lifecycle::Active {
                    vis_ctrl.sync_mobile_status_notification(false);
                } else if prev != Lifecycle::Active {
                    vis_ctrl.refresh_mobile_runtime_status();
                }
            }
        });
    }

    let content_ctrl = ctrl.clone();
    let content = move || {
        // Ensure desktop window resize commits (both breakpoint swaps and intermediate text wrapping/reflow)
        // place and rasterize affected views immediately instead of deferring text nodes during live resize.
        if is_desktop {
            let prev_window_size = Rc::new(Cell::new(window()));
            effect(move || {
                let next = window();
                if prev_window_size.replace(next) != next {
                    animate_layout(LayoutAnimation::default());
                }
            });
        }

        // Bind live WindowRef, clamp narrow saved bounds, and switch into quiet background mode
        // whenever the window is minimized, hidden (Cmd+H), or OS lifecycle enters Background.
        if is_desktop {
            let win = current_window();
            content_ctrl.bind_main_window(win.clone());
            let unbind_ctrl = content_ctrl.clone();
            cleanup(move || {
                unbind_ctrl.unbind_main_window();
            });

            let vis_ctrl = content_ctrl.clone();
            let vis_win = win.clone();
            let was_focused = Cell::new(false);
            effect(move || {
                let is_open = vis_ctrl.window_open.get();
                let lc = lifecycle();
                let state = vis_win.state();
                let visible = is_open
                    && lc != Lifecycle::Background
                    && state.as_ref().is_none_or(|s| s.visible && !s.minimized);
                let focused =
                    visible && lc == Lifecycle::Active && state.as_ref().is_none_or(|s| s.focused);
                let refocused = !was_focused.replace(focused) && focused;
                if refocused && vis_ctrl.ui_visible.get_untracked() {
                    vis_ctrl.refresh_proxy_ownership();
                }
                vis_ctrl.set_ui_visible(visible);
            });

            let clamped = Rc::new(Cell::new(false));
            effect(move || {
                if clamped.get() {
                    return;
                }
                let Some(state) = win.state() else {
                    return;
                };
                clamped.set(true);
                if state.mode != WindowMode::Normal {
                    return;
                }
                let cur_w = state.content_bounds.size.width.0;
                let cur_h = state.content_bounds.size.height.0;
                if cur_w < MIN_WINDOW_WIDTH || cur_h < MIN_WINDOW_HEIGHT {
                    let chrome_w = (state.bounds.size.width.0 - cur_w).max(0.0);
                    let chrome_h = (state.bounds.size.height.0 - cur_h).max(0.0);
                    let mut frame = WindowFrame::default();
                    if cur_w < MIN_WINDOW_WIDTH {
                        frame.width = Some(px(MIN_WINDOW_WIDTH + chrome_w));
                    }
                    if cur_h < MIN_WINDOW_HEIGHT {
                        frame.height = Some(px(MIN_WINDOW_HEIGHT + chrome_h));
                    }
                    win.set_bounds(frame);
                }
            });
        }

        let active_tab = content_ctrl.active_tab;
        let show_diag = content_ctrl.show_diagnostics;
        let show_adv = content_ctrl.show_advanced_settings;
        let back_ctrl = content_ctrl.clone();
        let sidebar_ctrl = content_ctrl.clone();
        let header_ctrl = content_ctrl.clone();
        let overlay_ctrl = content_ctrl.clone();
        let modal_ctrl = content_ctrl.clone();
        let dock_ctrl = content_ctrl.clone();
        let protection_ctrl = content_ctrl.clone();
        let filters_ctrl = content_ctrl.clone();
        let activity_ctrl = content_ctrl.clone();
        let settings_ctrl = content_ctrl.clone();
        let (tab_op, tab_tx, tab_ty) = adaptive_nav_motion(active_tab, AppTab::index);
        let is_mobile_os = content_ctrl.is_mobile();
        let keyboard_visible = move || is_mobile_os && keyboard_height().0 > 20.0;
        let has_in_app_back = move || {
            !is_desktop
                && (active_tab.get() != AppTab::Protection || show_diag.get() || show_adv.get())
        };

        view()
            .relative()
            .flex_1()
            .flex_row()
            .bg(Palette::CANVAS)
            .text_color(Palette::TEXT_PRIMARY)
            // Conditional Android predictive-back listener: only mounted when inside a sub-view
            // or expanded disclosure so root Protection preserves native predictive back-to-home.
            .child(when(has_in_app_back, move || {
                let c = back_ctrl.clone();
                on_back_press(move || {
                    if c.active_tab.get_untracked() == AppTab::Settings
                        && c.show_advanced_settings.get_untracked()
                    {
                        c.show_advanced_settings.set(false);
                        true
                    } else if c.active_tab.get_untracked() == AppTab::Protection
                        && c.show_diagnostics.get_untracked()
                    {
                        c.show_diagnostics.set(false);
                        true
                    } else if c.active_tab.get_untracked() != AppTab::Protection {
                        c.active_tab.set(AppTab::Protection);
                        c.refresh_telemetry();
                        true
                    } else {
                        false
                    }
                });
                view().size_0()
            }))
            // Desktop / Tablet left navigation sidebar on wide viewports (>= 760pt).
            .child(when(is_wide_layout, move || {
                desktop_sidebar(sidebar_ctrl.clone())
            }))
            .child(
                view()
                    .relative()
                    .flex_1()
                    .min_w(px(0.0))
                    .pt_safe_area()
                    .pr_safe_area()
                    .style_when(move || !is_wide_layout(), |s| s.pl_safe_area())
                    .style_with(move |s| {
                        let kb = keyboard_height().0;
                        let sb = safe_area().bottom.0;
                        if is_wide_layout() {
                            s.pb(px(sb.max(kb)))
                        } else if kb > 20.0 {
                            s.pb(px(kb))
                        } else {
                            s
                        }
                    })
                    .child(top_header(header_ctrl.clone()))
                    .child(
                        view()
                            .flex_1()
                            .overflow_hidden()
                            .bind_opacity(&tab_op)
                            .bind_translate_x(&tab_tx)
                            .bind_translate_y(&tab_ty)
                            .child(when(
                                move || active_tab.get() == AppTab::Protection,
                                move || protection_screen(protection_ctrl.clone()),
                            ))
                            .child(when(
                                move || active_tab.get() == AppTab::Filters,
                                move || filters_screen(filters_ctrl.clone()),
                            ))
                            .child(when(
                                move || active_tab.get() == AppTab::Activity,
                                move || activity_screen(activity_ctrl.clone()),
                            ))
                            .child(when(
                                move || active_tab.get() == AppTab::Settings,
                                move || settings_screen(settings_ctrl.clone()),
                            )),
                    )
                    // Floating Toast anchored over the active content pane below top_header.
                    .child(toast_overlay(overlay_ctrl.clone()))
                    // Mobile pill NavigationDock anchored cleanly below the scroll viewport
                    // on compact screens (< 760pt) and hidden while the soft keyboard is open.
                    .child(when(
                        move || !is_wide_layout() && !keyboard_visible(),
                        move || bottom_nav(dock_ctrl.clone()),
                    )),
            )
            // Root-level blocking modal scrims (dim and guard both sidebar and content on wide viewports).
            .child(modal_overlay(modal_ctrl))
    };

    let mut window_attrs = WindowAttributes::default();
    window_attrs.min_size = Some(Some(size(px(MIN_WINDOW_WIDTH), px(MIN_WINDOW_HEIGHT))));

    let close_ctrl = ctrl;
    app_window()
        .id("main")
        .open(window_open)
        .on_open_change(move |change| {
            if !change.open {
                close_ctrl.enter_window_closed_background();
            }
        })
        .title("AdShield")
        .default_size(size(px(1040.0), px(720.0)))
        .restore_bounds(true)
        .attributes(window_attrs)
        .content(content)
}

#[cfg(test)]
mod app_tests;
