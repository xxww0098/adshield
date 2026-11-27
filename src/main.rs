//! Runs the Rust application directly on the machine's native backend.

#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

#[cfg(target_os = "linux")]
use nsh_platform_linux as platform;
#[cfg(target_os = "macos")]
use nsh_platform_macos as platform;
#[cfg(target_os = "windows")]
use nsh_platform_windows as platform;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn main() -> impl std::process::Termination {
    adshield::logging::init();
    #[cfg(target_os = "macos")]
    let macos_icon = {
        let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("assets/icon-macos.png");
        p.exists().then_some(p)
    };
    platform::run_app(
        platform::AppSource::Rust(platform::Root::of::<adshield::App>()),
        platform::AppOptions {
            title: "AdShield".to_owned(),
            #[cfg(target_os = "macos")]
            icon: macos_icon,
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            app_id: "com.adshield.app".to_owned(),
            size: (1040, 720),
            ..Default::default()
        },
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
compile_error!(
    "Run this binary on macOS, Windows or Linux; use the TSX entry with nsh run for iOS and Android."
);
