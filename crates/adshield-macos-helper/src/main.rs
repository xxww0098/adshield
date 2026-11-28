//! `adshield-helper`: `SMAppService.daemon` (`BundleProgram`) binary entrypoint.
//!
//! Runs cleanly on macOS when launched by `launchd`, and compiles cleanly as a minimal stub
//! on non-macOS hosts so cross-platform CI (`ubuntu-24.04`) stays green.

use std::path::PathBuf;

use adshield_macos_helper::{
    AuditTokenPolicy, DEFAULT_HELPER_CA_DIR, HelperService, RootCaStore,
    perform_local_uninstall_cleanup,
};

#[tokio::main]
async fn main() {
    let team_id = std::env::var("ADSHIELD_TEAM_ID").unwrap_or_default();
    let ca_dir = std::env::var("ADSHIELD_CA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_HELPER_CA_DIR));
    let app_bundle = PathBuf::from("/Applications/AdShield.app");

    if std::env::args().any(|a| a == "--check-uninstall") {
        let store = RootCaStore::new(&ca_dir);
        match perform_local_uninstall_cleanup(&app_bundle, &store, cfg!(target_os = "macos")) {
            Ok(outcome) => {
                if let Ok(json) = serde_json::to_string(&outcome) {
                    println!("{json}");
                }
            }
            Err(err) => {
                eprintln!("adshield-helper local uninstall check failed: {err}");
                std::process::exit(1);
            }
        }
        return;
    }

    let _service = HelperService::new(
        AuditTokenPolicy::adshield_default(team_id),
        RootCaStore::new(&ca_dir),
    );

    // Wait cleanly for SIGTERM/SIGINT while launchd manages the MachService / XPC lifecycle.
    let _ = tokio::signal::ctrl_c().await;
}
