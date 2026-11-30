//! Native cross-platform desktop & deep-link shell powered by NSH (`nsh_core::element::desktop`).
//!
//! Wires up:
//! - System Tray icon + live status tooltip + quick-control context menu (macOS, Windows, Linux)
//! - Native Application Menu Bar with keyboard shortcuts (`Cmd/Ctrl+1..4`, `Cmd/Ctrl+Shift+P`, `Cmd/Ctrl+R`)
//! - Global Hotkey (`CmdOrCtrl+Shift+A`) to toggle AdShield from any application
//! - Launch at Login status sync (`SMAppService` on macOS, `Run` key on Windows, XDG autostart on Linux)
//! - Cross-platform `adshield://` URL scheme deep-link handler (iOS, Android, macOS, Windows, Linux)

use std::{cell::Cell, rc::Rc};

use adshield_dns::BlockMode;
use nsh_core::{
    desktop::{MenuRole, QuitMode},
    element::{
        ImageSrc,
        desktop::{
            MenuItem, Tray, launch_at_login, on_reopen, register_global_shortcut,
            set_application_menu, set_quit_mode, set_tray, unregister_global_shortcut,
        },
    },
    prelude::*,
};

use crate::{
    i18n::Lang,
    state::{AppController, AppTab},
    ui::icons::{TRAY_SHIELD_ACTIVE, TRAY_SHIELD_PAUSED},
};

/// Deduplication key for the native Application Menu Bar (excludes high-frequency traffic stats).
#[derive(Clone, Copy, PartialEq, Eq)]
struct MenuStateKey {
    lang: Lang,
    active: bool,
    block_mode: BlockMode,
    proxy_running: bool,
}

/// Deduplication key for the native System Tray (only rebuilds when visible tray fields change).
#[derive(Clone, Copy, PartialEq, Eq)]
struct TrayStateKey {
    lang: Lang,
    active: bool,
    block_mode: BlockMode,
    proxy_running: bool,
    blocked_queries: u64,
}

/// Global hotkey registered on desktop platforms (macOS, Windows, Linux) to toggle protection.
pub const GLOBAL_TOGGLE_SHORTCUT: &str = "CmdOrCtrl+Shift+A";

/// Installs all NSH desktop & deep-link integrations once for the root [`crate::App`] component.
///
/// Safe to call on every platform: desktop-only APIs (`set_tray`, `set_application_menu`,
/// `register_global_shortcut`, `launch_at_login`) are no-ops on mobile and Web.
pub fn install_platform_shell(ctrl: &AppController) {
    // 1. Sync Launch-at-Login status and keep the process alive in the tray when the window closes.
    if ctrl.platform.is_desktop {
        set_macos_dock_name("AdShield");
        // Closing the window destroys the UI tree & native NSWindow while keeping the Rust
        // blocking core and System Tray running silently in the background until explicit Quit.
        set_quit_mode(QuitMode::Explicit);
        let reopen_ctrl = ctrl.clone();
        on_reopen(move || {
            tracing::info!("OS reopen requested; restoring main window");
            reopen_ctrl.show_main_window();
        });

        let login_ctrl = ctrl.clone();
        drop(spawn(async move {
            let enabled = launch_at_login().await;
            login_ctrl.launch_at_login.set(enabled);
        }));

        // 2. Register global hotkey (`CmdOrCtrl+Shift+A`) to toggle protection from anywhere.
        let hotkey_ctrl = ctrl.clone();
        drop(register_global_shortcut(
            GLOBAL_TOGGLE_SHORTCUT,
            move || {
                tracing::info!(
                    shortcut = GLOBAL_TOGGLE_SHORTCUT,
                    "Global shortcut triggered"
                );
                hotkey_ctrl.toggle_protection_from_shell();
            },
        ));
        cleanup(|| {
            tracing::debug!("Tearing down desktop shell integrations");
            unregister_global_shortcut(GLOBAL_TOGGLE_SHORTCUT);
            set_tray(None);
            set_application_menu(None);
        });

        // 3a. Keep native Application Menu Bar synchronized ONLY on menu-relevant state changes
        //     (never subscribed to high-frequency `traffic_stats` updates).
        let menu_ctrl = ctrl.clone();
        let last_menu_key: Rc<Cell<Option<MenuStateKey>>> = Rc::new(Cell::new(None));
        effect(move || {
            let active = menu_ctrl.protection_enabled.get();
            let block_mode = menu_ctrl.block_mode.get();
            let proxy_running = menu_ctrl.local_proxy_addr.get().is_some();
            let lang = menu_ctrl.lang();

            let key = MenuStateKey {
                lang,
                active,
                block_mode,
                proxy_running,
            };
            if last_menu_key.replace(Some(key)) == Some(key) {
                return;
            }
            tracing::debug!(
                ?lang,
                active,
                ?block_mode,
                proxy_running,
                "Updating application menu"
            );
            install_app_menu(&menu_ctrl, lang, active, block_mode, proxy_running);
        });

        // 3b. Keep System Tray synchronized independently via `tray_blocked_queries` (coalesced in
        //     background so filter-engine bursts never churn NSStatusItem / NSMenu allocations).
        let tray_ctrl = ctrl.clone();
        let last_tray_key: Rc<Cell<Option<TrayStateKey>>> = Rc::new(Cell::new(None));
        effect(move || {
            let active = tray_ctrl.protection_enabled.get();
            let block_mode = tray_ctrl.block_mode.get();
            let blocked_queries = tray_ctrl.tray_blocked_queries.get();
            let proxy_running = tray_ctrl.local_proxy_addr.get().is_some();
            let lang = tray_ctrl.lang();

            let key = TrayStateKey {
                lang,
                active,
                block_mode,
                proxy_running,
                blocked_queries,
            };
            if last_tray_key.replace(Some(key)) == Some(key) {
                return;
            }
            tracing::debug!(
                ?lang,
                active,
                ?block_mode,
                proxy_running,
                blocked_queries,
                "Updating system tray"
            );
            install_system_tray(
                &tray_ctrl,
                lang,
                active,
                block_mode,
                blocked_queries,
                proxy_running,
            );
        });
    }

    // 4. Quiet update check: packaged desktop uses NSH; Android asks GitHub and
    //    only prompts when a newer release exists. Dev, test, iOS, and Web skip it.
    #[cfg(not(target_arch = "wasm32"))]
    if (ctrl.platform.is_desktop || ctrl.platform.is_android)
        && !crate::system_proxy::is_headless_fake()
    {
        ctrl.check_for_updates(true);
    }

    // 5. Listen for incoming `adshield://...` deep links across mobile & desktop.
    let link_ctrl = ctrl.clone();
    drop(spawn(async move {
        loop {
            let url = next_url_scheme_open().await;
            if url.is_empty() {
                break;
            }
            let action = sanitize_deep_link_action(&url);
            tracing::info!(action, "Received deep link");
            link_ctrl.handle_deep_link(&url);
        }
    }));

    // 5. Listen for OS notification presses (e.g. tapping the persistent status card
    //    returns cleanly to the Protection dashboard).
    let notif_press_ctrl = ctrl.clone();
    drop(spawn(async move {
        loop {
            let pressed_id = next_notification_press().await;
            if pressed_id.is_empty() {
                break;
            }
            tracing::info!(notification_id = %pressed_id, "OS notification pressed");
            match pressed_id.as_str() {
                "adshield.status" => {
                    notif_press_ctrl.active_tab.set(AppTab::Protection);
                    notif_press_ctrl.show_main_window();
                }
                "adshield.sync.done" | "adshield.sync.failed" => {
                    notif_press_ctrl.active_tab.set(AppTab::Filters);
                    notif_press_ctrl.show_main_window();
                }
                "adshield.upstream.error" => {
                    notif_press_ctrl.active_tab.set(AppTab::Activity);
                    notif_press_ctrl.show_main_window();
                    notif_press_ctrl.refresh_telemetry();
                }
                _ => {
                    notif_press_ctrl.show_main_window();
                }
            }
        }
    }));
}

/// Extracts a privacy-safe deep-link route/action name for logging.
///
/// Logs only the sanitized action segment of `adshield://<action>`, `"abp:subscribe"`, or `"sdns"`,
/// never full URLs, filter locations, DNS stamps, query parameters (`domain=...`, `url=...`), or fragments.
fn sanitize_deep_link_action(url: &str) -> &str {
    let trimmed = url.trim();
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        if scheme.eq_ignore_ascii_case("sdns") {
            return if rest.is_empty() { "<empty>" } else { "sdns" };
        }
        if scheme.eq_ignore_ascii_case("abp") {
            let action = rest.split(['?', '#', '/']).next().unwrap_or("");
            return if action.eq_ignore_ascii_case("subscribe") {
                "abp:subscribe"
            } else {
                "<redacted>"
            };
        }
        if !scheme.eq_ignore_ascii_case("adshield") {
            return "<redacted>";
        }
        let host = rest.split(['?', '#', '/']).next().unwrap_or("");
        if host.is_empty() {
            return "<empty>";
        }
        if host.len() <= 32
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return host;
        }
        return "<redacted>";
    }

    if let Some((scheme, rest)) = trimmed.split_once(':') {
        if scheme.eq_ignore_ascii_case("abp") {
            let action = rest
                .trim_start_matches('/')
                .split(['?', '#', '/'])
                .next()
                .unwrap_or("");
            return if action.eq_ignore_ascii_case("subscribe") {
                "abp:subscribe"
            } else {
                "<redacted>"
            };
        }
        return "<redacted>";
    }

    "<invalid>"
}

fn install_app_menu(
    ctrl: &AppController,
    lang: Lang,
    active: bool,
    block_mode: BlockMode,
    proxy_running: bool,
) {
    let toggle_ctrl = ctrl.clone();
    let refresh_ctrl = ctrl.clone();
    let proxy_ctrl = ctrl.clone();
    let mode_null = ctrl.clone();
    let mode_nx = ctrl.clone();
    let mode_ref = ctrl.clone();
    let nav_home = ctrl.clone();
    let nav_filters = ctrl.clone();
    let nav_activity = ctrl.clone();
    let nav_settings = ctrl.clone();

    let mut app_items = vec![MenuItem::role(MenuRole::About)];
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    {
        let update_ctrl = ctrl.clone();
        app_items.push(
            MenuItem::new(lang.menu_check_updates())
                .on_select(move || update_ctrl.check_for_updates(false)),
        );
    }
    app_items.extend([
        MenuItem::separator(),
        MenuItem::role(MenuRole::Hide),
        MenuItem::role(MenuRole::HideOthers),
        MenuItem::role(MenuRole::ShowAll),
        MenuItem::separator(),
        MenuItem::role(MenuRole::Quit),
    ]);
    let app_submenu = MenuItem::submenu("AdShield", app_items);

    let shield_submenu = MenuItem::submenu(
        lang.menu_shield(),
        [
            MenuItem::new(lang.menu_toggle_protection(active))
                .shortcut("CmdOrCtrl+Shift+P")
                .on_select(move || toggle_ctrl.toggle_protection_from_shell()),
            MenuItem::new(lang.menu_refresh_lists())
                .shortcut("CmdOrCtrl+R")
                .on_select(move || refresh_ctrl.refresh_subscriptions()),
            MenuItem::separator(),
            MenuItem::submenu(
                lang.block_mode_title(),
                [
                    MenuItem::new(lang.block_mode_full(BlockMode::NullIp))
                        .checked(block_mode == BlockMode::NullIp)
                        .on_select(move || {
                            mode_null.select_block_mode_from_shell(BlockMode::NullIp)
                        }),
                    MenuItem::new(lang.block_mode_full(BlockMode::NxDomain))
                        .checked(block_mode == BlockMode::NxDomain)
                        .on_select(move || {
                            mode_nx.select_block_mode_from_shell(BlockMode::NxDomain)
                        }),
                    MenuItem::new(lang.block_mode_full(BlockMode::Refused))
                        .checked(block_mode == BlockMode::Refused)
                        .on_select(move || {
                            mode_ref.select_block_mode_from_shell(BlockMode::Refused)
                        }),
                ],
            ),
            MenuItem::separator(),
            MenuItem::new(lang.menu_toggle_proxy(proxy_running))
                .on_select(move || proxy_ctrl.toggle_local_dns_proxy_from_shell()),
        ],
    );

    let view_submenu = MenuItem::submenu(
        lang.menu_navigate(),
        [
            MenuItem::new(lang.tab_label(AppTab::Protection))
                .shortcut("CmdOrCtrl+1")
                .on_select(move || nav_home.active_tab.set(AppTab::Protection)),
            MenuItem::new(lang.tab_label(AppTab::Filters))
                .shortcut("CmdOrCtrl+2")
                .on_select(move || nav_filters.active_tab.set(AppTab::Filters)),
            MenuItem::new(lang.tab_label(AppTab::Activity))
                .shortcut("CmdOrCtrl+3")
                .on_select(move || {
                    nav_activity.active_tab.set(AppTab::Activity);
                    nav_activity.refresh_telemetry();
                }),
            MenuItem::new(lang.tab_label(AppTab::Settings))
                .shortcut("CmdOrCtrl+4")
                .on_select(move || nav_settings.active_tab.set(AppTab::Settings)),
        ],
    );

    let edit_submenu = MenuItem::submenu(
        lang.menu_edit(),
        [
            MenuItem::role(MenuRole::Undo),
            MenuItem::role(MenuRole::Redo),
            MenuItem::separator(),
            MenuItem::role(MenuRole::Cut),
            MenuItem::role(MenuRole::Copy),
            MenuItem::role(MenuRole::Paste),
            MenuItem::role(MenuRole::SelectAll),
        ],
    );

    let window_submenu = MenuItem::submenu(
        lang.menu_window(),
        [
            MenuItem::role(MenuRole::Minimize),
            MenuItem::role(MenuRole::Zoom),
        ],
    );

    set_application_menu(vec![
        app_submenu,
        shield_submenu,
        view_submenu,
        edit_submenu,
        window_submenu,
    ]);
}

fn install_system_tray(
    ctrl: &AppController,
    lang: Lang,
    active: bool,
    block_mode: BlockMode,
    blocked_queries: u64,
    proxy_running: bool,
) {
    let toggle_ctrl = ctrl.clone();
    let mode_null = ctrl.clone();
    let mode_nx = ctrl.clone();
    let mode_ref = ctrl.clone();
    let proxy_ctrl = ctrl.clone();
    let show_dash = ctrl.clone();
    let show_activity = ctrl.clone();

    let tooltip = lang.fmt_tray_tooltip(active, blocked_queries);

    let tray_icon = if active {
        TRAY_SHIELD_ACTIVE
    } else {
        TRAY_SHIELD_PAUSED
    };

    let mut tray_items = vec![
        MenuItem::new(lang.tray_status_item(active))
            .on_select(move || toggle_ctrl.toggle_protection_from_shell()),
        MenuItem::separator(),
        MenuItem::submenu(
            lang.block_mode_title(),
            [
                MenuItem::new(lang.block_mode_full(BlockMode::NullIp))
                    .checked(block_mode == BlockMode::NullIp)
                    .on_select(move || mode_null.select_block_mode_from_shell(BlockMode::NullIp)),
                MenuItem::new(lang.block_mode_full(BlockMode::NxDomain))
                    .checked(block_mode == BlockMode::NxDomain)
                    .on_select(move || mode_nx.select_block_mode_from_shell(BlockMode::NxDomain)),
                MenuItem::new(lang.block_mode_full(BlockMode::Refused))
                    .checked(block_mode == BlockMode::Refused)
                    .on_select(move || mode_ref.select_block_mode_from_shell(BlockMode::Refused)),
            ],
        ),
        MenuItem::new(lang.menu_toggle_proxy(proxy_running))
            .on_select(move || proxy_ctrl.toggle_local_dns_proxy_from_shell()),
        MenuItem::separator(),
        MenuItem::new(lang.tray_open_dashboard()).on_select(move || {
            show_dash.active_tab.set(AppTab::Protection);
            show_dash.show_main_window();
        }),
        MenuItem::new(lang.tray_open_activity()).on_select(move || {
            show_activity.active_tab.set(AppTab::Activity);
            show_activity.show_main_window();
        }),
        MenuItem::separator(),
    ];
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    {
        let update_ctrl = ctrl.clone();
        tray_items.push(
            MenuItem::new(lang.menu_check_updates())
                .on_select(move || update_ctrl.check_for_updates(false)),
        );
        tray_items.push(MenuItem::separator());
    }
    tray_items.push(MenuItem::role(MenuRole::Quit));

    let click_ctrl = ctrl.clone();
    let tray = Tray::default()
        .icon(ImageSrc::svg_markup(tray_icon))
        .tooltip(tooltip)
        .on_click(move |_| {
            click_ctrl.show_main_window();
        })
        .menu(tray_items);

    set_tray(tray);
}

/// Sets the macOS Dock / LaunchServices display name when launched from an
/// unbundled development binary (`nsh dev`, `nsh run`, `cargo run`) so the
/// Dock shows `"AdShield"` instead of the raw executable filename.
///
/// Strictly compiled ONLY in macOS debug builds so zero private LaunchServices
/// SPI symbol strings exist in any release binary.
#[cfg(all(target_os = "macos", debug_assertions))]
fn set_macos_dock_name(name: &str) {
    use std::ffi::{CString, c_char, c_int, c_void};

    // Packaged `.app` bundles already get their name from `Info.plist`.
    let in_bundle = std::env::current_exe().ok().is_some_and(|p| {
        p.components()
            .any(|c| c.as_os_str().to_string_lossy().ends_with(".app"))
    });
    if in_bundle {
        return;
    }

    const RTLD_LAZY: c_int = 0x1;
    const K_LS_DEFAULT_SESSION_ID: c_int = -2;
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    unsafe extern "C" {
        fn dlopen(path: *const c_char, mode: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> c_int;
        fn CFStringCreateWithCString(
            alloc: *const c_void,
            c_str: *const c_char,
            encoding: u32,
        ) -> *const c_void;
        fn CFRelease(cf: *const c_void);
    }

    let Ok(c_name) = CString::new(name) else {
        return;
    };

    // SAFETY: `CORESERVICES_PATH` is a NUL-terminated static path to the system
    // CoreServices framework; `dlopen`/`dlsym` return null on failure and we
    // validate every pointer before dereferencing or calling it.
    unsafe {
        let handle = dlopen(
            c"/System/Library/Frameworks/CoreServices.framework/CoreServices".as_ptr(),
            RTLD_LAZY,
        );
        if handle.is_null() {
            return;
        }

        let get_asn_sym = dlsym(handle, c"_LSGetCurrentApplicationASN".as_ptr());
        let set_item_sym = dlsym(handle, c"_LSSetApplicationInformationItem".as_ptr());
        let key_sym = dlsym(handle, c"_kLSDisplayNameKey".as_ptr()) as *const *const c_void;

        if !get_asn_sym.is_null() && !set_item_sym.is_null() && !key_sym.is_null() {
            let get_asn: unsafe extern "C" fn() -> *const c_void = std::mem::transmute(get_asn_sym);
            let set_item: unsafe extern "C" fn(
                c_int,
                *const c_void,
                *const c_void,
                *const c_void,
                *mut *const c_void,
            ) -> i32 = std::mem::transmute(set_item_sym);

            let asn = get_asn();
            let key = *key_sym;
            if !asn.is_null() && !key.is_null() {
                let cf_name = CFStringCreateWithCString(
                    std::ptr::null(),
                    c_name.as_ptr(),
                    K_CF_STRING_ENCODING_UTF8,
                );
                if !cf_name.is_null() {
                    let _ = set_item(
                        K_LS_DEFAULT_SESSION_ID,
                        asn,
                        key,
                        cf_name,
                        std::ptr::null_mut(),
                    );
                    CFRelease(cf_name);
                }
            }
        }

        dlclose(handle);
    }
}

#[cfg(not(all(target_os = "macos", debug_assertions)))]
fn set_macos_dock_name(_name: &str) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_deep_link_action_without_leaking_queries_or_domains() {
        assert_eq!(
            sanitize_deep_link_action("adshield://check?domain=secret.example.test"),
            "check"
        );
        assert_eq!(
            sanitize_deep_link_action(
                "adshield://add-list?name=Private&url=https://example.test/list.txt?token=abc"
            ),
            "add-list"
        );
        assert_eq!(sanitize_deep_link_action("adshield://pause"), "pause");
        assert_eq!(
            sanitize_deep_link_action("ADSHIELD://toggle/extra#frag"),
            "toggle"
        );
        assert_eq!(
            sanitize_deep_link_action("adshield://secret.domain.test"),
            "<redacted>"
        );
        assert_eq!(
            sanitize_deep_link_action("https://example.test/path?secret=1"),
            "<redacted>"
        );
        assert_eq!(
            sanitize_deep_link_action("adshield://?domain=a.test"),
            "<empty>"
        );
        assert_eq!(
            sanitize_deep_link_action(
                "abp:subscribe?location=https%3A%2F%2Ffilters.example.test%2Flist.txt&title=Private"
            ),
            "abp:subscribe"
        );
        assert_eq!(
            sanitize_deep_link_action(
                "ABP://subscribe?location=https%3A%2F%2Ffilters.example.test%2Flist.txt"
            ),
            "abp:subscribe"
        );
        assert_eq!(sanitize_deep_link_action("sdns://AgAAAAAAAAAAAA"), "sdns");
        assert_eq!(sanitize_deep_link_action("not-a-deep-link"), "<invalid>");
    }
}
