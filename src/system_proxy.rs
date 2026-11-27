//! Crash-safe OS system proxy manager for desktop AdShield.
//!
//! On macOS, automatically discovers active network services (`networksetup`), snapshots their
//! exact HTTP / HTTPS / SOCKS5 proxy settings to an atomic backup file, detects any existing
//! upstream proxy (such as FlClash / Clash / Surge on `127.0.0.1:7890`) so AdShield chains
//! allowed traffic seamlessly without breaking the user's proxy, and restores the exact prior
//! settings on pause, app close, or `SIGTERM` / `SIGINT`.
//!
//! Under headless `nsh test`, NSH automatically installs [`HeadlessSystemProxyFake`] via
//! `Registry::fake`, ensuring automated tests never touch the developer's live OS network settings.

use std::sync::{
    Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};

use adshield_dns::UpstreamProxy;
use nsh_core::{JsonValue, fake::Fake};
use serde::{Deserialize, Serialize};

/// Saved proxy state for a single protocol (HTTP, HTTPS, or SOCKS5).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyEndpoint {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
}

impl ProxyEndpoint {
    fn points_to_local_port(&self, port: u16) -> bool {
        self.enabled && self.port == port && is_loopback_host(&self.host)
    }

    fn as_http_upstream(&self, ignore_port: u16) -> Option<UpstreamProxy> {
        if self.enabled && !self.host.is_empty() && self.port > 0 && !self.points_to_local_port(ignore_port) {
            Some(UpstreamProxy::Http {
                host: self.host.clone(),
                port: self.port,
            })
        } else {
            None
        }
    }

    fn as_socks_upstream(&self, ignore_port: u16) -> Option<UpstreamProxy> {
        if self.enabled && !self.host.is_empty() && self.port > 0 && !self.points_to_local_port(ignore_port) {
            Some(UpstreamProxy::Socks5 {
                host: self.host.clone(),
                port: self.port,
            })
        } else {
            None
        }
    }
}

/// Snapshot of a single OS network service's proxy settings before AdShield takeover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceProxySnapshot {
    pub service: String,
    pub web: ProxyEndpoint,
    pub secure_web: ProxyEndpoint,
    pub socks: ProxyEndpoint,
}

/// Persisted crash-recovery backup of OS proxy state prior to AdShield activation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemProxyBackup {
    pub adshield_port: u16,
    pub services: Vec<ServiceProxySnapshot>,
}

/// Outcome of activating OS system proxy takeover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemProxyActivation {
    /// Previously configured upstream proxy (e.g. FlClash `127.0.0.1:7890`) to chain allowed traffic through.
    pub chained_upstream: Option<UpstreamProxy>,
    /// Active OS network services routed through AdShield.
    pub active_services: Vec<String>,
    /// Whether OS system-wide proxy settings were actually updated (true on macOS / fake; false if manual).
    pub os_configured: bool,
}

#[derive(Debug, Default)]
struct FakeProxyState {
    initial_upstream: Option<UpstreamProxy>,
    active_port: Option<u16>,
    chained_upstream: Option<UpstreamProxy>,
    restore_count: u64,
    fail_next_enable: Option<String>,
}

static HEADLESS_FAKE_ACTIVE: AtomicBool = AtomicBool::new(false);
static FAKE_STATE: OnceLock<Mutex<FakeProxyState>> = OnceLock::new();
#[cfg(target_os = "macos")]
static ACTIVE_BACKUP: OnceLock<Mutex<Option<SystemProxyBackup>>> = OnceLock::new();
static SIGNAL_HOOK_INSTALLED: AtomicBool = AtomicBool::new(false);

fn fake_state() -> &'static Mutex<FakeProxyState> {
    FAKE_STATE.get_or_init(|| Mutex::new(FakeProxyState::default()))
}

#[cfg(target_os = "macos")]
fn active_backup() -> &'static Mutex<Option<SystemProxyBackup>> {
    ACTIVE_BACKUP.get_or_init(|| Mutex::new(None))
}

/// Returns `true` when running inside headless `nsh test`.
#[must_use]
pub fn is_headless_fake() -> bool {
    HEADLESS_FAKE_ACTIVE.load(Ordering::SeqCst)
}

/// Headless stand-in automatically installed by `nsh test` so E2E tests exercise the exact
/// desktop system-proxy lifecycle & FlClash upstream chaining without touching host Wi-Fi settings.
pub struct HeadlessSystemProxyFake;

impl Fake for HeadlessSystemProxyFake {
    fn install(&self) {
        HEADLESS_FAKE_ACTIVE.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = fake_state().lock() {
            *guard = FakeProxyState::default();
        }
    }

    fn call(&self, method: &str, args: &[JsonValue]) -> Result<JsonValue, String> {
        let mut guard = fake_state()
            .lock()
            .map_err(|_| "fake state poisoned".to_owned())?;
        match method {
            "setInitialUpstream" => {
                if args.is_empty() || args[0].is_null() {
                    guard.initial_upstream = None;
                } else {
                    let host = args[0]
                        .get("host")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("127.0.0.1")
                        .to_owned();
                    let port = args[0]
                        .get("port")
                        .and_then(JsonValue::as_u64)
                        .and_then(|p| u16::try_from(p).ok())
                        .ok_or_else(|| "missing valid port".to_owned())?;
                    let kind = args[0]
                        .get("kind")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("http");
                    guard.initial_upstream = Some(if kind.eq_ignore_ascii_case("socks5") {
                        UpstreamProxy::Socks5 { host, port }
                    } else {
                        UpstreamProxy::Http { host, port }
                    });
                }
                Ok(JsonValue::Null)
            }
            "failNextEnable" => {
                guard.fail_next_enable = args
                    .first()
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned);
                Ok(JsonValue::Null)
            }
            "probeConnect" => {
                let port = guard
                    .active_port
                    .ok_or_else(|| "no active system proxy port".to_owned())?;
                let target = args
                    .first()
                    .and_then(JsonValue::as_str)
                    .unwrap_or("ads.google.com:443")
                    .to_owned();
                drop(guard);

                use std::io::{Read, Write};
                let mut stream = std::net::TcpStream::connect(("127.0.0.1", port))
                    .map_err(|e| format!("probe connect failed: {e}"))?;
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
                let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
                stream
                    .write_all(req.as_bytes())
                    .map_err(|e| format!("probe write failed: {e}"))?;
                let mut buf = [0u8; 256];
                let n = stream
                    .read(&mut buf)
                    .map_err(|e| format!("probe read failed: {e}"))?;
                Ok(JsonValue::String(
                    String::from_utf8_lossy(&buf[..n]).into_owned(),
                ))
            }
            "state" => Ok(serde_json::json!({
                "activePort": guard.active_port,
                "chainedUpstream": guard.chained_upstream.as_ref().map(UpstreamProxy::display_addr),
                "restoreCount": guard.restore_count,
            })),
            other => Err(format!("unknown system_proxy fake method: {other}")),
        }
    }
}

/// Activates OS system proxy pointing to `127.0.0.1:<adshield_port>`, saving a crash-recovery
/// snapshot, invoking `on_upstream_detected` *before* mutating OS network settings so upstream
/// chaining (e.g. FlClash) is armed before the first packet arrives, and returning the activation summary.
///
/// # Errors
///
/// Returns a human-readable error message if the OS rejected modifying system proxy settings.
pub fn enable_system_proxy(
    adshield_port: u16,
    on_upstream_detected: impl FnOnce(Option<UpstreamProxy>),
) -> Result<SystemProxyActivation, String> {
    if is_headless_fake() {
        let mut guard = fake_state()
            .lock()
            .map_err(|_| "fake state lock error".to_owned())?;
        if let Some(err) = guard.fail_next_enable.take() {
            return Err(err);
        }
        guard.active_port = Some(adshield_port);
        guard.chained_upstream = guard.initial_upstream.clone();
        on_upstream_detected(guard.chained_upstream.clone());
        return Ok(SystemProxyActivation {
            chained_upstream: guard.chained_upstream.clone(),
            active_services: vec!["Wi-Fi".to_owned()],
            os_configured: true,
        });
    }

    #[cfg(target_os = "macos")]
    {
        enable_macos_system_proxy(adshield_port, on_upstream_detected)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = adshield_port;
        on_upstream_detected(None);
        Ok(SystemProxyActivation {
            chained_upstream: None,
            active_services: Vec::new(),
            os_configured: false,
        })
    }
}

/// Restores the OS system proxy to the exact snapshot saved before AdShield activation
/// (preserving any manual change the user made in another app such as FlClash).
pub fn restore_system_proxy() {
    if is_headless_fake() {
        if let Ok(mut guard) = fake_state().lock()
            && guard.active_port.take().is_some()
        {
            guard.chained_upstream = None;
            guard.restore_count += 1;
        }
    } else {
        #[cfg(target_os = "macos")]
        restore_macos_system_proxy();
    }
}

/// Installs a one-time safe signal handler (`SIGTERM` / `SIGINT`) in real desktop builds so
/// `./dev.sh stop`, `./dev.sh` restart, or `Ctrl+C` always restores the original system proxy
/// (e.g. FlClash) cleanly before process exit.
///
/// Reuses the active Tokio runtime when called inside an async context (avoiding an extra OS
/// thread and standalone Tokio runtime), falling back to a dedicated current-thread runtime only
/// if no runtime is currently active.
pub fn install_exit_restore_handler() {
    if is_headless_fake() || SIGNAL_HOOK_INSTALLED.swap(true, Ordering::SeqCst) {
        return;
    }

    #[cfg(unix)]
    {
        let wait_and_restore = async {
            use tokio::signal::unix::{SignalKind, signal};
            let Ok(mut sigterm) = signal(SignalKind::terminate()) else {
                tracing::warn!("Failed to install SIGTERM system-proxy restore hook");
                return;
            };
            let Ok(mut sigint) = signal(SignalKind::interrupt()) else {
                tracing::warn!("Failed to install SIGINT system-proxy restore hook");
                return;
            };
            let sig_name = tokio::select! {
                _ = sigterm.recv() => "SIGTERM",
                _ = sigint.recv() => "SIGINT",
            };
            tracing::info!(signal = sig_name, "Termination signal received; restoring OS system proxy");
            restore_system_proxy();
            std::process::exit(0);
        };

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            tracing::debug!(reused_runtime = true, "Installed exit system-proxy restore handler");
            handle.spawn(wait_and_restore);
        } else {
            tracing::debug!(reused_runtime = false, "Installed exit system-proxy restore handler");
            std::thread::spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                rt.block_on(wait_and_restore);
            });
        }
    }
}

/// Extracts the best existing upstream proxy from a saved service snapshot, never returning
/// a self-loop back to `adshield_port`.
#[must_use]
pub fn detect_upstream_from_backup(
    backup: &SystemProxyBackup,
    adshield_port: u16,
) -> Option<UpstreamProxy> {
    for svc in &backup.services {
        if let Some(up) = svc.secure_web.as_http_upstream(adshield_port) {
            return Some(up);
        }
        if let Some(up) = svc.web.as_http_upstream(adshield_port) {
            return Some(up);
        }
        if let Some(up) = svc.socks.as_socks_upstream(adshield_port) {
            return Some(up);
        }
    }
    None
}

/// Parses `networksetup -getwebproxy` / `-getsecurewebproxy` / `-getsocksfirewallproxy` output.
#[must_use]
pub fn parse_networksetup_proxy(stdout: &str) -> ProxyEndpoint {
    let mut out = ProxyEndpoint::default();
    for line in stdout.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let k = key.trim();
        let v = val.trim();
        if k.eq_ignore_ascii_case("Enabled") {
            out.enabled = v.eq_ignore_ascii_case("Yes") || v == "1";
        } else if k.eq_ignore_ascii_case("Server") {
            out.host = v.to_owned();
        } else if k.eq_ignore_ascii_case("Port") {
            out.port = v.parse::<u16>().unwrap_or(0);
        }
    }
    out
}

/// Parses `networksetup -listallnetworkservices` into enabled service names.
#[must_use]
pub fn parse_networksetup_services(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty()
                && !line.starts_with("An asterisk")
                && !line.starts_with('*')
        })
        .map(str::to_owned)
        .collect()
}

/// Returns `true` when `networksetup -getinfo <service>` reports an active IPv4 or IPv6 address.
#[must_use]
pub fn networksetup_info_is_active(stdout: &str) -> bool {
    for line in stdout.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let k = key.trim();
        let v = val.trim();
        if (k.eq_ignore_ascii_case("IP address") || k.eq_ignore_ascii_case("IPv6 IP address"))
            && !v.is_empty()
            && !v.eq_ignore_ascii_case("none")
        {
            return true;
        }
    }
    false
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_matches(|c| c == '[' || c == ']');
    h.eq_ignore_ascii_case("localhost") || h == "127.0.0.1" || h == "::1"
}

#[cfg(target_os = "macos")]
fn backup_file_path() -> std::path::PathBuf {
    std::env::temp_dir().join("adshield-sysproxy-backup.json")
}

#[cfg(target_os = "macos")]
fn run_networksetup(args: &[&str]) -> Result<String, String> {
    let output = std::process::Command::new("/usr/sbin/networksetup")
        .args(args)
        .output()
        .map_err(|e| format!("failed to run networksetup: {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        Err(format!("networksetup {} failed: {detail}", args.join(" ")))
    }
}

#[cfg(target_os = "macos")]
fn snapshot_service(service: &str) -> Result<ServiceProxySnapshot, String> {
    let web_out = run_networksetup(&["-getwebproxy", service])?;
    let secure_out = run_networksetup(&["-getsecurewebproxy", service])?;
    let socks_out = run_networksetup(&["-getsocksfirewallproxy", service])?;
    Ok(ServiceProxySnapshot {
        service: service.to_owned(),
        web: parse_networksetup_proxy(&web_out),
        secure_web: parse_networksetup_proxy(&secure_out),
        socks: parse_networksetup_proxy(&socks_out),
    })
}

#[cfg(target_os = "macos")]
fn discover_active_macos_services() -> Result<Vec<String>, String> {
    let list_out = run_networksetup(&["-listallnetworkservices"])?;
    let all = parse_networksetup_services(&list_out);
    let mut active = Vec::new();
    for svc in &all {
        if let Ok(info) = run_networksetup(&["-getinfo", svc])
            && networksetup_info_is_active(&info)
        {
            active.push(svc.clone());
        }
    }
    if active.is_empty() {
        if let Some(wifi) = all.iter().find(|s| s.eq_ignore_ascii_case("Wi-Fi")) {
            active.push(wifi.clone());
        } else if let Some(first) = all.first() {
            active.push(first.clone());
        }
    }
    Ok(active)
}

#[cfg(target_os = "macos")]
fn enable_macos_system_proxy(
    adshield_port: u16,
    on_upstream_detected: impl FnOnce(Option<UpstreamProxy>),
) -> Result<SystemProxyActivation, String> {
    let active_services = discover_active_macos_services()?;
    if active_services.is_empty() {
        return Err("No active macOS network service found".to_owned());
    }

    let mut current_snapshots = Vec::with_capacity(active_services.len());
    for svc in &active_services {
        current_snapshots.push(snapshot_service(svc)?);
    }

    // Crash recovery: if a prior AdShield process was SIGKILLed leaving the system proxy on its
    // stale port, reuse the saved original snapshot so we never lose FlClash / original settings!
    let backup_path = backup_file_path();
    let recovered_services = std::fs::read_to_string(&backup_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<SystemProxyBackup>(&raw).ok())
        .filter(|stale| {
            current_snapshots.iter().any(|cur| {
                cur.web.points_to_local_port(stale.adshield_port)
                    || cur.secure_web.points_to_local_port(stale.adshield_port)
                    || cur.socks.points_to_local_port(stale.adshield_port)
            })
        })
        .map(|stale| stale.services);

    // Also reuse our own in-memory backup if re-enabling while already pointing to us.
    let existing_mem = active_backup()
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .filter(|prev| {
            current_snapshots.iter().any(|cur| {
                cur.web.points_to_local_port(prev.adshield_port)
                    || cur.secure_web.points_to_local_port(prev.adshield_port)
                    || cur.socks.points_to_local_port(prev.adshield_port)
            })
        })
        .map(|prev| prev.services);

    let original_services = existing_mem
        .or(recovered_services)
        .unwrap_or(current_snapshots);

    let backup = SystemProxyBackup {
        adshield_port,
        services: original_services,
    };
    let chained_upstream = detect_upstream_from_backup(&backup, adshield_port);
    tracing::info!(
        adshield_port,
        services = ?active_services,
        chained_upstream = ?chained_upstream.as_ref().map(UpstreamProxy::display_addr),
        "Enabling macOS system proxy"
    );

    // Arm upstream chaining (e.g. FlClash 127.0.0.1:7890) BEFORE switching macOS system proxy.
    on_upstream_detected(chained_upstream.clone());

    // Persist backup BEFORE mutating any OS network settings.
    if let Ok(json) = serde_json::to_string_pretty(&backup) {
        let _ = std::fs::write(&backup_path, json);
    }
    if let Ok(mut guard) = active_backup().lock() {
        *guard = Some(backup.clone());
    }

    let port_str = adshield_port.to_string();
    for svc_snap in &backup.services {
        let svc = svc_snap.service.as_str();
        let apply_res = (|| -> Result<(), String> {
            run_networksetup(&["-setwebproxy", svc, "127.0.0.1", &port_str])?;
            run_networksetup(&["-setsecurewebproxy", svc, "127.0.0.1", &port_str])?;
            // If SOCKS was originally enabled (e.g. FlClash mixed-port), route SOCKS through
            // AdShield too so SOCKS apps are filtered and chained onward to FlClash.
            if svc_snap.socks.enabled {
                run_networksetup(&["-setsocksfirewallproxy", svc, "127.0.0.1", &port_str])?;
            }
            // Only seed local bypass domains when none exist; never overwrite user/FlClash ExceptionsList.
            if let Ok(bypass) = run_networksetup(&["-getproxybypassdomains", svc])
                && (bypass.trim().is_empty() || bypass.contains("There aren't any bypass domains"))
            {
                let _ = run_networksetup(&[
                    "-setproxybypassdomains",
                    svc,
                    "localhost",
                    "127.0.0.1",
                    "*.local",
                    "169.254/16",
                    "10.0.0.0/8",
                    "192.168.0.0/16",
                ]);
            }
            Ok(())
        })();

        if let Err(err) = apply_res {
            tracing::warn!(service = svc, error = %err, "Failed applying macOS system proxy; rolling back");
            restore_macos_system_proxy();
            return Err(err);
        }
    }

    let active_names = backup.services.iter().map(|s| s.service.clone()).collect();
    tracing::info!(adshield_port, services = ?active_names, "macOS system proxy enabled");
    Ok(SystemProxyActivation {
        chained_upstream,
        active_services: active_names,
        os_configured: true,
    })
}

#[cfg(target_os = "macos")]
fn restore_macos_system_proxy() {
    let backup_path = backup_file_path();
    let backup = active_backup()
        .lock()
        .ok()
        .and_then(|mut g| g.take())
        .or_else(|| {
            std::fs::read_to_string(&backup_path)
                .ok()
                .and_then(|raw| serde_json::from_str::<SystemProxyBackup>(&raw).ok())
        });

    let Some(backup) = backup else {
        return;
    };

    tracing::info!(
        adshield_port = backup.adshield_port,
        service_count = backup.services.len(),
        "Restoring macOS system proxy from backup"
    );

    for orig in &backup.services {
        let svc = orig.service.as_str();
        let current = snapshot_service(svc).ok();

        // Only restore each protocol if it STILL points to AdShield's port, so manual user
        // changes made in FlClash or System Settings while AdShield ran are never overwritten.
        let restore_web = current
            .as_ref()
            .is_none_or(|c| c.web.points_to_local_port(backup.adshield_port));
        if restore_web {
            if orig.web.enabled && !orig.web.host.is_empty() && orig.web.port > 0 {
                let p = orig.web.port.to_string();
                let _ = run_networksetup(&["-setwebproxy", svc, &orig.web.host, &p]);
            } else {
                let _ = run_networksetup(&["-setwebproxystate", svc, "off"]);
            }
        }

        let restore_secure = current
            .as_ref()
            .is_none_or(|c| c.secure_web.points_to_local_port(backup.adshield_port));
        if restore_secure {
            if orig.secure_web.enabled
                && !orig.secure_web.host.is_empty()
                && orig.secure_web.port > 0
            {
                let p = orig.secure_web.port.to_string();
                let _ = run_networksetup(&["-setsecurewebproxy", svc, &orig.secure_web.host, &p]);
            } else {
                let _ = run_networksetup(&["-setsecurewebproxystate", svc, "off"]);
            }
        }

        let restore_socks = current
            .as_ref()
            .is_none_or(|c| c.socks.points_to_local_port(backup.adshield_port));
        if restore_socks {
            if orig.socks.enabled && !orig.socks.host.is_empty() && orig.socks.port > 0 {
                let p = orig.socks.port.to_string();
                let _ = run_networksetup(&["-setsocksfirewallproxy", svc, &orig.socks.host, &p]);
            } else {
                let _ = run_networksetup(&["-setsocksfirewallproxystate", svc, "off"]);
            }
        }
    }

    let _ = std::fs::remove_file(&backup_path);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_macos_networksetup_outputs_and_detects_flclash_upstream() {
        let services_out = "\
An asterisk (*) denotes that a network service is disabled.
USB 10/100 LAN
*Disabled VPN
Wi-Fi
Thunderbolt Bridge
";
        assert_eq!(
            parse_networksetup_services(services_out),
            vec!["USB 10/100 LAN", "Wi-Fi", "Thunderbolt Bridge"]
        );

        let wifi_info = "\
DHCP Configuration
IP address: 192.168.31.8
Subnet mask: 255.255.255.0
IPv6 IP address: none
";
        let disconnected_info = "\
DHCP Configuration
Client ID:
IPv6 IP address: none
";
        assert!(networksetup_info_is_active(wifi_info));
        assert!(!networksetup_info_is_active(disconnected_info));

        let flclash_proxy = "\
Enabled: Yes
Server: 127.0.0.1
Port: 7890
Authenticated Proxy Enabled: 0
";
        let parsed = parse_networksetup_proxy(flclash_proxy);
        assert_eq!(
            parsed,
            ProxyEndpoint {
                enabled: true,
                host: "127.0.0.1".to_owned(),
                port: 7890,
            }
        );

        let backup = SystemProxyBackup {
            adshield_port: 17890,
            services: vec![ServiceProxySnapshot {
                service: "Wi-Fi".to_owned(),
                web: parsed.clone(),
                secure_web: parsed.clone(),
                socks: parsed,
            }],
        };
        assert_eq!(
            detect_upstream_from_backup(&backup, 17890),
            Some(UpstreamProxy::Http {
                host: "127.0.0.1".to_owned(),
                port: 7890,
            })
        );
        // Never self-loop if backup somehow matched our own port
        assert_eq!(detect_upstream_from_backup(&backup, 7890), None);
    }
}
