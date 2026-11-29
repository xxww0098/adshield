//! `adshield-helper`: `SMAppService.daemon` (`BundleProgram`) binary entrypoint.
//!
//! Serves audited length-prefixed JSON IPC requests over a Unix domain socket with kernel-verified
//! macOS `audit_token_t` (`SecCodeCopyGuestWithAttributes`) peer authentication, and compiles
//! cleanly on non-macOS hosts so cross-platform CI (`ubuntu-24.04`) stays green.

use std::{path::PathBuf, sync::Arc};

use adshield_macos_helper::{
    AuditTokenPolicy, DEFAULT_HELPER_CA_DIR, HelperService, RootCaStore,
    perform_local_uninstall_cleanup,
};

#[cfg(unix)]
fn default_socket_path(ca_dir: &std::path::Path) -> PathBuf {
    if let Ok(explicit) = std::env::var("ADSHIELD_HELPER_SOCKET")
        && !explicit.trim().is_empty()
    {
        return PathBuf::from(explicit);
    }
    // SAFETY: `libc::geteuid()` is a read-only syscall taking no pointers.
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        PathBuf::from(adshield_macos_helper::DEFAULT_HELPER_SOCKET_PATH)
    } else {
        ca_dir.join("helper.sock")
    }
}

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

    let service = Arc::new(HelperService::new(
        AuditTokenPolicy::adshield_default(team_id),
        RootCaStore::new(&ca_dir),
    ));

    #[cfg(unix)]
    {
        let socket_path = default_socket_path(&ca_dir);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let sig_tx = shutdown_tx.clone();
        tokio::spawn(async move {
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }
            let _ = sig_tx.send(true);
        });

        if let Err(err) = adshield_macos_helper::run_unix_ipc_server(
            &socket_path,
            service,
            Arc::new(adshield_macos_helper::KernelPeerIdentityResolver),
            shutdown_rx,
        )
        .await
        {
            eprintln!(
                "adshield-helper IPC server failed on {}: {err}",
                socket_path.display()
            );
            std::process::exit(1);
        }
    }

    #[cfg(not(unix))]
    {
        let _ = service;
        let _ = tokio::signal::ctrl_c().await;
    }
}
