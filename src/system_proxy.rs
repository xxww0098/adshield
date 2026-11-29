//! Crash-safe OS system proxy manager for desktop AdShield.
//!
//! On macOS, automatically discovers active network services (`networksetup`), snapshots their
//! exact HTTP / HTTPS / SOCKS5 proxy settings to an atomic app-private backup file, detects any
//! existing upstream proxy (such as a local proxy on `127.0.0.1:7890`) so AdShield chains
//! allowed traffic seamlessly without breaking the user's proxy, and restores the exact prior
//! settings on pause, app close, or `SIGTERM` / `SIGINT`.
//!
//! Under headless `nsh test`, NSH automatically installs [`HeadlessSystemProxyFake`] via
//! `Registry::fake`, ensuring automated tests never touch the developer's live OS network settings.

use std::sync::{
    Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};

use adshield_proto::{UpstreamProxy, is_loopback_host};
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
        if self.enabled
            && is_valid_proxy_endpoint(&self.host, self.port)
            && !self.points_to_local_port(ignore_port)
        {
            Some(UpstreamProxy::Http {
                host: self.host.clone(),
                port: self.port,
            })
        } else {
            None
        }
    }

    fn as_socks_upstream(&self, ignore_port: u16) -> Option<UpstreamProxy> {
        if self.enabled
            && is_valid_proxy_endpoint(&self.host, self.port)
            && !self.points_to_local_port(ignore_port)
        {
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
    /// Original `networksetup -getproxybypassdomains` entries prior to AdShield takeover.
    /// `None` only when deserializing a legacy backup or if reading bypass domains failed.
    #[serde(default)]
    pub bypass_domains: Option<Vec<String>>,
}

/// Required loopback and private/LAN bypass entries merged into macOS `ExceptionsList` while
/// AdShield's system proxy is active so local targets do not hit the proxy with
/// `allow_private_targets = false` and fail with HTTP 502.
pub const REQUIRED_LOCAL_BYPASS_DOMAINS: &[&str] = &[
    "localhost",
    "127.0.0.1",
    "::1",
    "*.local",
    "*.lan",
    "169.254/16",
    "fe80::/10",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

/// Persisted crash-recovery backup of OS proxy state prior to AdShield activation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemProxyBackup {
    pub adshield_port: u16,
    pub services: Vec<ServiceProxySnapshot>,
}

/// Outcome of activating OS system proxy takeover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemProxyActivation {
    /// Previously configured upstream proxy (e.g. a local proxy on `127.0.0.1:7890`) to chain allowed traffic through.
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
/// desktop system-proxy lifecycle & upstream proxy chaining without touching host Wi-Fi settings.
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
                guard.fail_next_enable =
                    args.first().and_then(JsonValue::as_str).map(str::to_owned);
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
/// proxy chaining is armed before the first packet arrives, and returning the activation summary.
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
/// (preserving any manual change the user made in another app or System Settings).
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
/// cleanly before process exit.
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
            tracing::info!(
                signal = sig_name,
                "Termination signal received; restoring OS system proxy"
            );
            restore_system_proxy();
            std::process::exit(0);
        };

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            tracing::debug!(
                reused_runtime = true,
                "Installed exit system-proxy restore handler"
            );
            handle.spawn(wait_and_restore);
        } else {
            tracing::debug!(
                reused_runtime = false,
                "Installed exit system-proxy restore handler"
            );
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
            !line.is_empty() && !line.starts_with("An asterisk") && !line.starts_with('*')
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

/// Validates that a proxy host is a safe IPv4/IPv6 literal or DNS hostname without whitespace,
/// control characters, shell/CLI metacharacters, or a leading `-`.
#[must_use]
pub fn is_valid_proxy_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('-') {
        return false;
    }
    if host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }

    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if unbracketed.parse::<std::net::IpAddr>().is_ok() {
        if host.starts_with('[') {
            return unbracketed.parse::<std::net::Ipv6Addr>().is_ok();
        }
        return true;
    }
    if host.starts_with('[') || host.ends_with(']') {
        return false;
    }

    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() || trimmed.starts_with('.') || trimmed.ends_with('.') {
        return false;
    }
    trimmed.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Validates that a proxy bypass domain/CIDR entry is safe to pass to `networksetup`
/// (non-empty, bounded length, no leading `-`, no whitespace/control or shell characters).
#[must_use]
pub fn is_valid_bypass_domain(entry: &str) -> bool {
    !entry.is_empty()
        && entry.len() <= 253
        && !entry.starts_with('-')
        && entry.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'.' | b'-' | b'_' | b'*' | b'/' | b':' | b'[' | b']')
        })
}

/// Parses `networksetup -getproxybypassdomains <service>` stdout into deduplicated valid entries.
///
/// Returns an empty `Vec` when macOS reports `"There aren't any bypass domains..."` or empty output.
#[must_use]
pub fn parse_networksetup_bypass_domains(stdout: &str) -> Vec<String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty()
        || trimmed
            .to_ascii_lowercase()
            .contains("there aren't any bypass domains")
    {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    for line in stdout.lines() {
        let entry = line.trim();
        if entry.is_empty()
            || entry.eq_ignore_ascii_case("empty")
            || !is_valid_bypass_domain(entry)
        {
            continue;
        }
        if !out.iter().any(|existing| existing.eq_ignore_ascii_case(entry)) {
            out.push(entry.to_owned());
        }
    }
    out
}

/// Merges `existing` OS bypass domains with `required` local/private bypass entries,
/// preserving user-configured entries and order while deduplicating case-insensitively.
#[must_use]
pub fn merge_bypass_domains(existing: &[String], required: &[&str]) -> Vec<String> {
    let mut merged: Vec<String> = Vec::with_capacity(existing.len() + required.len());
    for entry in existing {
        let clean = entry.trim();
        if is_valid_bypass_domain(clean)
            && !clean.eq_ignore_ascii_case("empty")
            && !merged.iter().any(|e| e.eq_ignore_ascii_case(clean))
        {
            merged.push(clean.to_owned());
        }
    }
    for &req in required {
        let clean = req.trim();
        if is_valid_bypass_domain(clean)
            && !clean.eq_ignore_ascii_case("empty")
            && !merged.iter().any(|e| e.eq_ignore_ascii_case(clean))
        {
            merged.push(clean.to_owned());
        }
    }
    merged
}

/// Builds the exact `networksetup -setproxybypassdomains` argument list for `service`.
///
/// Uses macOS's documented `"Empty"` sentinel when `domains` contains no valid entries so
/// restoring an originally empty bypass list clears all entries cleanly.
#[must_use]
pub fn build_networksetup_set_bypass_args(service: &str, domains: &[String]) -> Vec<String> {
    let mut args = vec!["-setproxybypassdomains".to_owned(), service.to_owned()];
    let mut added: Vec<String> = Vec::new();
    for entry in domains {
        let clean = entry.trim();
        if is_valid_bypass_domain(clean)
            && !clean.eq_ignore_ascii_case("empty")
            && !added.iter().any(|e| e.eq_ignore_ascii_case(clean))
        {
            added.push(clean.to_owned());
        }
    }
    if added.is_empty() {
        args.push("Empty".to_owned());
    } else {
        args.extend(added);
    }
    args
}

/// Determines whether saved original bypass domains should be restored for `orig`,
/// avoiding clobbering manual or third-party proxy changes made while AdShield was active.
#[must_use]
pub fn should_restore_bypass_domains<'a>(
    adshield_port: u16,
    orig: &'a ServiceProxySnapshot,
    current: Option<&ServiceProxySnapshot>,
) -> Option<&'a [String]> {
    let saved = orig.bypass_domains.as_deref()?;
    if let Some(cur) = current {
        let still_owned = cur.web.points_to_local_port(adshield_port)
            || cur.secure_web.points_to_local_port(adshield_port)
            || cur.socks.points_to_local_port(adshield_port);
        if !still_owned {
            return None;
        }
    }
    Some(saved)
}

/// Validates that a proxy endpoint has a safe hostname/IP and a valid TCP port (`1..=65535`).
#[must_use]
pub fn is_valid_proxy_endpoint(host: &str, port: u16) -> bool {
    port > 0 && is_valid_proxy_host(host)
}

#[cfg(target_os = "macos")]
fn is_valid_service_name(service: &str) -> bool {
    !service.is_empty() && !service.starts_with('-') && !service.chars().any(char::is_control)
}

#[cfg(any(target_os = "macos", test))]
const BACKUP_FILE_NAME: &str = "sysproxy-backup.json";

#[cfg(any(target_os = "macos", test))]
fn backup_file_path_from_home(home: Option<&std::ffi::OsStr>) -> Option<std::path::PathBuf> {
    let home = home.filter(|h| !h.is_empty())?;
    Some(
        std::path::PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join(crate::logging::LOG_SUBSYSTEM)
            .join(BACKUP_FILE_NAME),
    )
}

#[cfg(target_os = "macos")]
fn backup_file_path() -> Option<std::path::PathBuf> {
    backup_file_path_from_home(std::env::var_os("HOME").as_deref())
}

#[cfg(any(target_os = "macos", test))]
fn ensure_not_symlink(path: &std::path::Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to access symlinked system proxy backup path",
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(any(target_os = "macos", test))]
fn read_backup_file(path: &std::path::Path) -> Option<SystemProxyBackup> {
    use std::io::Read as _;

    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        tracing::warn!("Refusing to read non-regular or symlinked system proxy backup file");
        return None;
    }

    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        const O_NOFOLLOW: i32 = 0x0100;
        open_opts.custom_flags(O_NOFOLLOW);
    }

    let mut file = open_opts.open(path).ok()?;
    let opened_meta = file.metadata().ok()?;
    if !opened_meta.file_type().is_file() {
        return None;
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw).ok()?;
    serde_json::from_str::<SystemProxyBackup>(&raw).ok()
}

#[cfg(any(target_os = "macos", test))]
fn write_backup_file(path: &std::path::Path, backup: &SystemProxyBackup) -> std::io::Result<()> {
    use std::io::Write as _;

    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "system proxy backup path has no parent directory",
        )
    })?;

    ensure_not_symlink(parent)?;
    std::fs::create_dir_all(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }

    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to overwrite symlinked or non-regular system proxy backup file",
        ));
    }

    let json = serde_json::to_string_pretty(backup).map_err(std::io::Error::other)?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp_path = parent.join(format!(
        ".{BACKUP_FILE_NAME}.tmp.{}.{nanos}",
        std::process::id()
    ));

    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_opts.mode(0o600);
    }

    let write_res = (|| -> std::io::Result<()> {
        let mut file = open_opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(json.as_bytes())?;
        file.sync_all()?;
        drop(file);
        ensure_not_symlink(path)?;
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(target_os = "macos")]
fn remove_backup_file(path: &std::path::Path) {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_file()
        && !meta.file_type().is_symlink()
    {
        let _ = std::fs::remove_file(path);
    }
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
    let bypass_domains = run_networksetup(&["-getproxybypassdomains", service])
        .ok()
        .map(|out| parse_networksetup_bypass_domains(&out));
    Ok(ServiceProxySnapshot {
        service: service.to_owned(),
        web: parse_networksetup_proxy(&web_out),
        secure_web: parse_networksetup_proxy(&secure_out),
        socks: parse_networksetup_proxy(&socks_out),
        bypass_domains,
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
    // stale port, reuse the saved original snapshot so we never lose the user's original settings.
    let backup_path = backup_file_path();
    let recovered_services = backup_path
        .as_deref()
        .and_then(read_backup_file)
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
    tracing::debug!(
        service_count = active_services.len(),
        has_chained_upstream = chained_upstream.is_some(),
        "Enabling macOS system proxy"
    );

    // Arm upstream chaining (if an existing local proxy was detected) BEFORE switching macOS system proxy.
    on_upstream_detected(chained_upstream.clone());

    // Persist backup BEFORE mutating any OS network settings.
    if let Some(ref path) = backup_path
        && let Err(err) = write_backup_file(path, &backup)
    {
        tracing::warn!(error = %err, "Failed to persist macOS system proxy backup file");
    }
    if let Ok(mut guard) = active_backup().lock() {
        *guard = Some(backup.clone());
    }

    let port_str = adshield_port.to_string();
    for svc_snap in &backup.services {
        let svc = svc_snap.service.as_str();
        if !is_valid_service_name(svc) {
            continue;
        }
        let apply_res = (|| -> Result<(), String> {
            run_networksetup(&["-setwebproxy", svc, "127.0.0.1", &port_str])?;
            run_networksetup(&["-setsecurewebproxy", svc, "127.0.0.1", &port_str])?;
            // If SOCKS was originally enabled (e.g. a local mixed-port proxy), route SOCKS through
            // AdShield too so SOCKS apps are filtered and chained onward to the upstream proxy.
            if svc_snap.socks.enabled {
                run_networksetup(&["-setsocksfirewallproxy", svc, "127.0.0.1", &port_str])?;
            }
            // Always merge required local/private bypass entries with the service's existing
            // ExceptionsList (never skipping just because defaults like `*.local` exist).
            let existing_bypass = svc_snap.bypass_domains.clone().unwrap_or_else(|| {
                run_networksetup(&["-getproxybypassdomains", svc])
                    .map(|out| parse_networksetup_bypass_domains(&out))
                    .unwrap_or_default()
            });
            let merged_bypass =
                merge_bypass_domains(&existing_bypass, REQUIRED_LOCAL_BYPASS_DOMAINS);
            let bypass_args = build_networksetup_set_bypass_args(svc, &merged_bypass);
            let bypass_arg_refs: Vec<&str> = bypass_args.iter().map(String::as_str).collect();
            if let Err(err) = run_networksetup(&bypass_arg_refs) {
                tracing::warn!(error = %err, "Failed updating macOS proxy bypass domains");
            }
            Ok(())
        })();

        if let Err(err) = apply_res {
            tracing::warn!("Failed applying macOS system proxy; rolling back");
            tracing::debug!(error = %err, "macOS system proxy apply error detail");
            restore_macos_system_proxy();
            return Err(err);
        }
    }

    let active_names: Vec<String> = backup.services.iter().map(|s| s.service.clone()).collect();
    tracing::debug!(
        service_count = active_names.len(),
        "macOS system proxy enabled"
    );
    Ok(SystemProxyActivation {
        chained_upstream,
        active_services: active_names,
        os_configured: true,
    })
}

#[cfg(target_os = "macos")]
fn restore_macos_protocol_proxy(
    svc: &str,
    adshield_port: u16,
    orig: &ProxyEndpoint,
    current: Option<&ProxyEndpoint>,
    set_flag: &str,
    state_flag: &str,
    label: &str,
) {
    // Only restore each protocol if it STILL points to AdShield's port, so manual user
    // changes made in another app or System Settings while AdShield ran are never overwritten.
    if current.is_some_and(|c| !c.points_to_local_port(adshield_port)) {
        return;
    }
    if orig.enabled && is_valid_proxy_endpoint(&orig.host, orig.port) {
        let port = orig.port.to_string();
        let _ = run_networksetup(&[set_flag, svc, &orig.host, &port]);
    } else {
        if orig.enabled {
            tracing::warn!(
                protocol = label,
                "Skipping invalid restored proxy endpoint; turning off"
            );
        }
        let _ = run_networksetup(&[state_flag, svc, "off"]);
    }
}

#[cfg(target_os = "macos")]
fn restore_macos_system_proxy() {
    let backup_path = backup_file_path();
    let backup = active_backup()
        .lock()
        .ok()
        .and_then(|mut g| g.take())
        .or_else(|| backup_path.as_deref().and_then(read_backup_file));

    let Some(backup) = backup else {
        return;
    };

    tracing::debug!(
        service_count = backup.services.len(),
        "Restoring macOS system proxy from backup"
    );

    for orig in &backup.services {
        let svc = orig.service.as_str();
        if !is_valid_service_name(svc) {
            tracing::warn!("Skipping invalid network service name in system proxy backup");
            continue;
        }
        let current = snapshot_service(svc).ok();
        restore_macos_protocol_proxy(
            svc,
            backup.adshield_port,
            &orig.web,
            current.as_ref().map(|c| &c.web),
            "-setwebproxy",
            "-setwebproxystate",
            "HTTP",
        );
        restore_macos_protocol_proxy(
            svc,
            backup.adshield_port,
            &orig.secure_web,
            current.as_ref().map(|c| &c.secure_web),
            "-setsecurewebproxy",
            "-setsecurewebproxystate",
            "HTTPS",
        );
        restore_macos_protocol_proxy(
            svc,
            backup.adshield_port,
            &orig.socks,
            current.as_ref().map(|c| &c.socks),
            "-setsocksfirewallproxy",
            "-setsocksfirewallproxystate",
            "SOCKS",
        );
        if let Some(orig_bypass) =
            should_restore_bypass_domains(backup.adshield_port, orig, current.as_ref())
        {
            let args = build_networksetup_set_bypass_args(svc, orig_bypass);
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            if let Err(err) = run_networksetup(&arg_refs) {
                tracing::warn!(error = %err, "Failed restoring macOS proxy bypass domains");
            }
        }
    }

    if let Some(ref path) = backup_path {
        remove_backup_file(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_macos_networksetup_outputs_and_detects_local_upstream() {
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

        let local_proxy = "\
Enabled: Yes
Server: 127.0.0.1
Port: 7890
Authenticated Proxy Enabled: 0
";
        let parsed = parse_networksetup_proxy(local_proxy);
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
                bypass_domains: Some(vec!["*.local".to_owned(), "169.254/16".to_owned()]),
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

    #[test]
    fn validates_restored_proxy_host_and_port() {
        assert!(is_valid_proxy_endpoint("127.0.0.1", 7890));
        assert!(is_valid_proxy_endpoint("::1", 7890));
        assert!(is_valid_proxy_endpoint("[::1]", 7890));
        assert!(is_valid_proxy_endpoint("localhost", 8080));
        assert!(is_valid_proxy_endpoint("proxy.internal.test", 65535));
        assert!(is_valid_proxy_endpoint("proxy.internal.test.", 1));

        assert!(!is_valid_proxy_endpoint("127.0.0.1", 0));
        assert!(!is_valid_proxy_endpoint("", 7890));
        assert!(!is_valid_proxy_endpoint("-setwebproxy", 7890));
        assert!(!is_valid_proxy_endpoint("-127.0.0.1", 7890));
        assert!(!is_valid_proxy_endpoint("127.0.0.1 8080", 7890));
        assert!(!is_valid_proxy_endpoint("127.0.0.1\n-flag", 7890));
        assert!(!is_valid_proxy_endpoint("127.0.0.1;id", 7890));
        assert!(!is_valid_proxy_endpoint("[127.0.0.1]", 7890));
        assert!(!is_valid_proxy_endpoint("bad..host.test", 7890));
        assert!(!is_valid_proxy_endpoint("-bad.host.test", 7890));
    }

    #[test]
    fn backup_file_uses_app_private_path_and_refuses_symlinks() {
        let fake_home = std::path::PathBuf::from("/Users/example");
        let resolved = backup_file_path_from_home(Some(fake_home.as_os_str()))
            .expect("should resolve app-private backup path");
        assert!(
            resolved.ends_with("Library/Application Support/com.adshield.app/sysproxy-backup.json")
        );
        assert!(!resolved.starts_with(std::env::temp_dir()));
        assert!(backup_file_path_from_home(None).is_none());

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let base_dir = std::env::temp_dir().join(format!(
            "adshield-sysproxy-test-{}-{nanos}",
            std::process::id()
        ));
        let app_dir = base_dir.join("app-private");
        let backup_path = app_dir.join(BACKUP_FILE_NAME);

        let sample = SystemProxyBackup {
            adshield_port: 17890,
            services: vec![ServiceProxySnapshot {
                service: "Wi-Fi".to_owned(),
                web: ProxyEndpoint {
                    enabled: true,
                    host: "127.0.0.1".to_owned(),
                    port: 7890,
                },
                secure_web: ProxyEndpoint::default(),
                socks: ProxyEndpoint::default(),
                bypass_domains: Some(vec![
                    "*.local".to_owned(),
                    "169.254/16".to_owned(),
                    "*.corp.example".to_owned(),
                ]),
            }],
        };

        write_backup_file(&backup_path, &sample).expect("write private backup");
        assert_eq!(read_backup_file(&backup_path), Some(sample.clone()));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            let dir_mode = std::fs::symlink_metadata(&app_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let file_mode = std::fs::symlink_metadata(&backup_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);

            let victim = base_dir.join("victim.json");
            std::fs::write(&victim, b"{}").unwrap();
            let symlink_path = app_dir.join("symlink-backup.json");
            std::os::unix::fs::symlink(&victim, &symlink_path).unwrap();

            assert!(read_backup_file(&symlink_path).is_none());
            assert!(write_backup_file(&symlink_path, &sample).is_err());
            assert_eq!(std::fs::read(&victim).unwrap(), b"{}");
        }

        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[test]
    fn bypass_domains_parse_merge_deduplicate_and_restore_cleanly() {
        // 1. Parsing empty / macOS sentinel output returns empty Vec.
        assert!(parse_networksetup_bypass_domains("").is_empty());
        assert!(
            parse_networksetup_bypass_domains("There aren't any bypass domains set on Wi-Fi.\n")
                .is_empty()
        );

        // 2. Parsing default macOS output + custom corporate domain deduplicates & rejects unsafe entries.
        let parsed = parse_networksetup_bypass_domains(
            "*.local\n169.254/16\n*.CORP.example\n*.corp.example\n-malicious-flag\nbad;cmd\nEmpty\n",
        );
        assert_eq!(parsed, vec!["*.local", "169.254/16", "*.CORP.example"]);

        // 3. Merging preserves existing user domains in order AND appends all missing private/local ranges
        //    without duplicating `*.local` or `169.254/16` (even case-insensitively).
        let existing = vec![
            "*.local".to_owned(),
            "169.254/16".to_owned(),
            "*.corp.example".to_owned(),
            "LOCALHOST".to_owned(),
        ];
        let merged = merge_bypass_domains(&existing, REQUIRED_LOCAL_BYPASS_DOMAINS);
        assert_eq!(
            merged,
            vec![
                "*.local",
                "169.254/16",
                "*.corp.example",
                "LOCALHOST",
                "127.0.0.1",
                "::1",
                "*.lan",
                "fe80::/10",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
            ]
        );
        // Re-merging an already merged list is idempotent.
        assert_eq!(
            merge_bypass_domains(&merged, REQUIRED_LOCAL_BYPASS_DOMAINS),
            merged
        );

        // 4. Restore argument builder restores exact original list or `"Empty"` if originally empty.
        assert_eq!(
            build_networksetup_set_bypass_args("Wi-Fi", &[]),
            vec!["-setproxybypassdomains", "Wi-Fi", "Empty"]
        );
        assert_eq!(
            build_networksetup_set_bypass_args(
                "Wi-Fi",
                &["*.local".to_owned(), "169.254/16".to_owned(), "-bad".to_owned()]
            ),
            vec!["-setproxybypassdomains", "Wi-Fi", "*.local", "169.254/16"]
        );

        // 5. Restore eligibility checks: restore when AdShield still owns proxy, skip if another app took over.
        let orig_with_bypass = ServiceProxySnapshot {
            service: "Wi-Fi".to_owned(),
            web: ProxyEndpoint::default(),
            secure_web: ProxyEndpoint::default(),
            socks: ProxyEndpoint::default(),
            bypass_domains: Some(vec!["*.local".to_owned(), "169.254/16".to_owned()]),
        };
        let cur_adshield = ServiceProxySnapshot {
            service: "Wi-Fi".to_owned(),
            web: ProxyEndpoint {
                enabled: true,
                host: "127.0.0.1".to_owned(),
                port: 17890,
            },
            secure_web: ProxyEndpoint {
                enabled: true,
                host: "127.0.0.1".to_owned(),
                port: 17890,
            },
            socks: ProxyEndpoint::default(),
            bypass_domains: Some(merged),
        };
        let cur_other_app = ServiceProxySnapshot {
            service: "Wi-Fi".to_owned(),
            web: ProxyEndpoint {
                enabled: true,
                host: "127.0.0.1".to_owned(),
                port: 7890,
            },
            secure_web: ProxyEndpoint {
                enabled: true,
                host: "127.0.0.1".to_owned(),
                port: 7890,
            },
            socks: ProxyEndpoint::default(),
            bypass_domains: Some(vec!["*.other.local".to_owned()]),
        };
        assert_eq!(
            should_restore_bypass_domains(17890, &orig_with_bypass, Some(&cur_adshield)),
            Some(["*.local".to_owned(), "169.254/16".to_owned()].as_slice())
        );
        assert_eq!(
            should_restore_bypass_domains(17890, &orig_with_bypass, None),
            Some(["*.local".to_owned(), "169.254/16".to_owned()].as_slice())
        );
        assert_eq!(
            should_restore_bypass_domains(17890, &orig_with_bypass, Some(&cur_other_app)),
            None
        );

        // Legacy backup JSON without `bypass_domains` deserializes to `None` and does not overwrite.
        let legacy_json = r#"{"service":"Wi-Fi","web":{"enabled":false,"host":"","port":0},"secure_web":{"enabled":false,"host":"","port":0},"socks":{"enabled":false,"host":"","port":0}}"#;
        let legacy_snap: ServiceProxySnapshot =
            serde_json::from_str(legacy_json).expect("legacy snapshot");
        assert!(legacy_snap.bypass_domains.is_none());
        assert_eq!(
            should_restore_bypass_domains(17890, &legacy_snap, Some(&cur_adshield)),
            None
        );
    }
}
