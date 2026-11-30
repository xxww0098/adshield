//! macOS Tier 1 (`NETransparentProxyProvider` System Extension + `SMAppService` Helper)
//! eligibility probe, `SCDynamicStore` DNS query helper, `OSSystemExtensionManager` /
//! `NETransparentProxyManager` / `NSXPCConnection` bridge, and control-plane backend adapter.

#[cfg(target_os = "macos")]
use std::ffi::{CStr, CString, c_char, c_int};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;

use adshield_proto::{ControlError, RuntimeStatus, RuntimeTier, ServiceConfig, SnapshotDescriptor};

use crate::control_plane::ControlPlaneBackend;
#[cfg(not(target_arch = "wasm32"))]
use crate::control_plane::{LocalDnsSlot, LocalDnsToggleAction};

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn adshield_macos_probe_tier1_signing() -> bool;
    fn adshield_macos_probe_tier1_active() -> bool;
    fn adshield_macos_request_sysext_activation(err_buf: *mut c_char, err_cap: usize) -> c_int;
    fn adshield_macos_configure_transparent_proxy(
        enable: bool,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> c_int;
    fn adshield_macos_xpc_apply_config(
        cfg_json: *const c_char,
        host_ctx_json: *const c_char,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> c_int;
    fn adshield_macos_xpc_reload_snapshot(
        staged_path_utf8: *const c_char,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> c_int;
    fn adshield_macos_xpc_stop_protection(err_buf: *mut c_char, err_cap: usize) -> c_int;
    fn adshield_macos_copy_system_dns_json(out_buf: *mut c_char, out_cap: usize) -> usize;
}

/// Outcome of submitting an `OSSystemExtensionManager` activation request on macOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysExtActivationOutcome {
    /// System Extension is active and ready.
    Activated,
    /// User must approve the System Extension in System Settings -> Privacy & Security.
    NeedsUserApproval,
}

/// Pure eligibility decision gate upholding the P0 Tier 1 safety invariant:
/// Tier 1 may ONLY be auto-selected when the signed app bundle embeds the SysExt,
/// the SysExt is genuinely activated/enabled in `NETransparentProxyManager`, AND
/// live XPC ping succeeds (and user did not opt out via `ADSHIELD_DISABLE_TIER1`).
///
/// A Developer ID signed `/Applications/AdShield.app` whose SysExt is NOT yet
/// approved/active MUST return `false` so Tier 3 zero-privilege desktop proxy keeps working!
#[must_use]
pub const fn evaluate_tier1_eligibility(
    signed_bundle_present: bool,
    sysext_activated: bool,
    xpc_reachable: bool,
    opt_out: bool,
) -> bool {
    signed_bundle_present && sysext_activated && xpc_reachable && !opt_out
}

#[cfg(target_os = "macos")]
fn tier1_env_opt_out() -> bool {
    std::env::var("ADSHIELD_DISABLE_TIER1")
        .ok()
        .is_some_and(|v| {
            let trimmed = v.trim();
            trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
        })
}

/// Returns `true` when running inside a Developer ID signed, Hardened Runtime
/// `/Applications/AdShield.app` that embeds the NetworkExtension System Extension bundle
/// (even if the user has not yet activated the extension in System Settings).
#[must_use]
pub fn is_tier1_signed_bundle_present() -> bool {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `adshield_macos_probe_tier1_signing` takes no pointers and performs read-only
        // `NSBundle` + `SecCodeCopySelf` checks inside an Objective-C `@autoreleasepool`.
        unsafe { adshield_macos_probe_tier1_signing() }
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Returns `true` ONLY when running on macOS inside a Developer ID signed, Hardened Runtime
/// `/Applications/AdShield.app` whose embedded `NETransparentProxyProvider` System Extension
/// is **genuinely installed, activated/enabled, AND reachable over live XPC** (and not opted out
/// via `ADSHIELD_DISABLE_TIER1=1`).
///
/// Unsigned local development runs (`./dev.sh`, `cargo run`, `nsh test`) AND signed apps whose
/// System Extension has not yet been approved/activated cleanly return `false`, ensuring AdShield
/// stays on Tier 3 zero-privilege system proxy instead of hijacking into an inactive backend.
#[must_use]
pub fn is_tier1_eligible() -> bool {
    #[cfg(target_os = "macos")]
    {
        if tier1_env_opt_out() {
            return false;
        }
        // SAFETY: `adshield_macos_probe_tier1_active` takes no pointers; it verifies code signing,
        // `NETransparentProxyManager` active status, and a 500ms-bounded live XPC ping.
        let active = unsafe { adshield_macos_probe_tier1_active() };
        evaluate_tier1_eligibility(active, active, active, false)
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Submits an `OSSystemExtensionRequest` activation request for `com.adshield.app.network-extension`.
///
/// # Errors
///
/// Returns [`ControlError::Unsupported`] on non-macOS or unsigned builds, or
/// [`ControlError::OperationFailed`] if macOS rejects activation.
pub fn request_sysext_activation() -> Result<SysExtActivationOutcome, ControlError> {
    #[cfg(target_os = "macos")]
    {
        if !is_tier1_signed_bundle_present() {
            return Err(ControlError::Unsupported(
                "System Extension activation requires Developer ID signed /Applications/AdShield.app",
            ));
        }
        let mut err_buf = [0u8; 512];
        // SAFETY: `err_buf` is a valid writable 512-byte buffer for NUL-terminated UTF-8 error text.
        let rc = unsafe {
            adshield_macos_request_sysext_activation(err_buf.as_mut_ptr().cast(), err_buf.len())
        };
        match rc {
            0 => Ok(SysExtActivationOutcome::Activated),
            1 => Ok(SysExtActivationOutcome::NeedsUserApproval),
            _ => Err(ControlError::OperationFailed(c_buf_to_string(
                &err_buf,
                "System Extension activation failed",
            ))),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(ControlError::Unsupported(
            "macOS System Extension activation is only available on macOS",
        ))
    }
}

/// Enables or disables the `NETransparentProxyManager` tunnel configuration on macOS.
///
/// # Errors
///
/// Returns [`ControlError`] if unsigned, unsupported, or preference save/start fails.
pub fn configure_transparent_proxy(enable: bool) -> Result<(), ControlError> {
    #[cfg(target_os = "macos")]
    {
        if !is_tier1_signed_bundle_present() {
            return Err(ControlError::Unsupported(
                "NETransparentProxyManager requires Developer ID signed /Applications/AdShield.app",
            ));
        }
        let mut err_buf = [0u8; 512];
        // SAFETY: `err_buf` is a valid writable 512-byte buffer.
        let rc = unsafe {
            adshield_macos_configure_transparent_proxy(
                enable,
                err_buf.as_mut_ptr().cast(),
                err_buf.len(),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(ControlError::OperationFailed(c_buf_to_string(
                &err_buf,
                "NETransparentProxyManager configuration failed",
            )))
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = enable;
        Err(ControlError::Unsupported(
            "NETransparentProxyManager is only available on macOS",
        ))
    }
}

#[cfg(target_os = "macos")]
fn c_buf_to_string(buf: &[u8], fallback: &str) -> String {
    let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    if nul_pos == 0 {
        return fallback.to_owned();
    }
    if nul_pos < buf.len()
        && let Ok(cstr) = CStr::from_bytes_with_nul(&buf[..=nul_pos])
        && let Ok(s) = cstr.to_str()
        && !s.is_empty()
    {
        return s.to_owned();
    }
    String::from_utf8_lossy(&buf[..nul_pos]).into_owned()
}

/// Queries active non-loopback macOS system DNS server IP strings via `SCDynamicStore`.
/// Returns an empty vector on non-macOS hosts or when unavailable.
#[must_use]
pub fn query_macos_system_dns_servers() -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        let mut buf = [0u8; 4096];
        // SAFETY: `buf` is a valid writable 4096-byte buffer; C bridge writes at most `buf.len() - 1`
        // UTF-8 JSON bytes plus a NUL terminator and returns the written byte count.
        let written =
            unsafe { adshield_macos_copy_system_dns_json(buf.as_mut_ptr().cast(), buf.len()) };
        if written == 0 || written >= buf.len() {
            return Vec::new();
        }
        std::str::from_utf8(&buf[..written])
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
            .unwrap_or_default()
    }
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

/// Control-plane adapter for macOS Tier 1 (`NETransparentProxyProvider` + `SMAppService` Helper).
#[derive(Debug)]
pub struct MacOsNetExtBackend {
    status: RuntimeStatus,
    staged_snapshot_path: Option<String>,
    #[cfg(not(target_arch = "wasm32"))]
    local_dns: LocalDnsSlot,
}

impl Default for MacOsNetExtBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsNetExtBackend {
    /// Creates a new idle Tier 1 macOS System Extension backend adapter.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            status: RuntimeStatus::idle(RuntimeTier::MacOsNetExt),
            staged_snapshot_path: None,
            #[cfg(not(target_arch = "wasm32"))]
            local_dns: LocalDnsSlot::new(),
        }
    }

    /// Sets the staged `ADSHSNAP` file path pushed to the live SysExt on `reload_snapshot`.
    pub fn set_staged_snapshot_path(&mut self, path: Option<String>) {
        self.staged_snapshot_path = path;
    }

    /// Triggers a live XPC snapshot reload for a specific staged `ADSHSNAP` file path.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if Tier 1 is inactive or XPC reload fails.
    pub fn reload_staged_snapshot_path(
        &mut self,
        staged_path: &str,
        snapshot: &SnapshotDescriptor,
    ) -> Result<(), ControlError> {
        self.staged_snapshot_path = Some(staged_path.to_owned());
        self.reload_snapshot(snapshot)
    }

    #[cfg(target_os = "macos")]
    fn reload_file(
        &mut self,
        snapshot: &SnapshotDescriptor,
        deliver: impl FnOnce(&str) -> Result<(), ControlError>,
    ) -> Result<(), ControlError> {
        let path = self
            .staged_snapshot_path
            .as_deref()
            .map(std::path::PathBuf::from)
            .or_else(adshield_flm::default_desktop_snapshot_path);
        let result = path
            .as_deref()
            .ok_or_else(|| ControlError::InvalidConfig("staged snapshot path unavailable".into()))
            .and_then(|path| deliver_verified_snapshot(path, snapshot, deliver));
        if let Err(err) = result {
            self.status.last_error = Some(err.to_string());
            return Err(err);
        }
        self.status.active_snapshot_generation = snapshot.generation;
        self.status.active_rule_count = usize::try_from(snapshot.rule_count).unwrap_or(usize::MAX);
        self.status.last_error = None;
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn deliver_verified_snapshot(
    path: &std::path::Path,
    descriptor: &SnapshotDescriptor,
    deliver: impl FnOnce(&str) -> Result<(), ControlError>,
) -> Result<(), ControlError> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    // The writer replaces its stage by rename. Pin that inode for the duration of the legacy XPC call.
    let source = std::fs::canonicalize(path)
        .map_err(|err| ControlError::OperationFailed(err.to_string()))?;
    let pinned = loop {
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        let candidate = path.with_file_name(format!(
            ".adshield-handoff-{}-{seq}.bin",
            std::process::id()
        ));
        match std::fs::hard_link(&source, &candidate) {
            Ok(()) => break candidate,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(ControlError::OperationFailed(err.to_string())),
        }
    };
    let result = (|| {
        let meta = std::fs::symlink_metadata(&pinned)
            .map_err(|err| ControlError::OperationFailed(err.to_string()))?;
        if !meta.is_file() || meta.len() != descriptor.byte_len {
            return Err(ControlError::InvalidConfig(
                "staged snapshot is not a regular file of the expected length".into(),
            ));
        }
        let bytes =
            std::fs::read(&pinned).map_err(|err| ControlError::OperationFailed(err.to_string()))?;
        let header = adshield_filter::RuleSnapshotView::open(&bytes)
            .map_err(|err| ControlError::InvalidConfig(err.to_string()))?
            .header();
        if descriptor.generation != header.generation
            || descriptor.rule_count != header.total_rule_count
            || descriptor.byte_len != bytes.len() as u64
            || descriptor.blake3_hex != header.blake3_hex()
        {
            return Err(ControlError::InvalidConfig(
                "staged snapshot differs from its descriptor".into(),
            ));
        }
        drop(bytes);
        let path = pinned.to_str().ok_or_else(|| {
            ControlError::InvalidConfig("staged snapshot path is not UTF-8".into())
        })?;
        deliver(path)
    })();
    if let Err(err) = std::fs::remove_file(&pinned) {
        tracing::warn!(error = %err, "Could not remove snapshot handoff file");
    }
    result
}

impl ControlPlaneBackend for MacOsNetExtBackend {
    fn tier(&self) -> RuntimeTier {
        RuntimeTier::MacOsNetExt
    }

    fn status(&self) -> RuntimeStatus {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let mut st = self.status.clone();
            st.local_dns_addr = self.local_dns.addr();
            st
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.status.clone()
        }
    }

    fn apply_config(&mut self, cfg: &ServiceConfig) -> Result<RuntimeStatus, ControlError> {
        if !is_tier1_eligible() {
            return Err(ControlError::Unsupported(
                "macOS Tier 1 requires an activated, XPC-reachable NetworkExtension inside signed /Applications/AdShield.app",
            ));
        }
        #[cfg(target_os = "macos")]
        {
            let cfg_json = serde_json::to_string(cfg)
                .map_err(|e| ControlError::InvalidConfig(e.to_string()))?;
            let host_ctx_json = serde_json::json!({
                "system_dns_servers": query_macos_system_dns_servers(),
            })
            .to_string();
            let cfg_c = CString::new(cfg_json)
                .map_err(|_| ControlError::InvalidConfig("config JSON contains NUL byte".into()))?;
            let host_c = CString::new(host_ctx_json).map_err(|_| {
                ControlError::InvalidConfig("host context JSON contains NUL byte".into())
            })?;
            let mut err_buf = [0u8; 512];
            // SAFETY: Valid NUL-terminated C strings and writable error buffer.
            let rc = unsafe {
                adshield_macos_xpc_apply_config(
                    cfg_c.as_ptr(),
                    host_c.as_ptr(),
                    err_buf.as_mut_ptr().cast(),
                    err_buf.len(),
                )
            };
            if rc != 0 {
                let msg = c_buf_to_string(&err_buf, "Failed to apply config over SysExt XPC");
                self.status.last_error = Some(msg.clone());
                return Err(ControlError::OperationFailed(msg));
            }
        }
        self.status.running = cfg.protection_enabled;
        self.status.https_mitm_active = cfg.protection_enabled && cfg.https.enabled;
        self.status.last_error = None;
        Ok(self.status.clone())
    }

    fn reload_snapshot(&mut self, snapshot: &SnapshotDescriptor) -> Result<(), ControlError> {
        #[cfg(target_os = "macos")]
        if is_tier1_eligible() {
            return self.reload_file(snapshot, |path| {
                let path_c = CString::new(path).map_err(|_| {
                    ControlError::InvalidConfig("staged snapshot path contains NUL byte".into())
                })?;
                let mut err_buf = [0u8; 512];
                // SAFETY: The path is NUL terminated and the error buffer is writable for its length.
                let rc = unsafe {
                    adshield_macos_xpc_reload_snapshot(
                        path_c.as_ptr(),
                        err_buf.as_mut_ptr().cast(),
                        err_buf.len(),
                    )
                };
                if rc != 0 {
                    return Err(ControlError::OperationFailed(c_buf_to_string(
                        &err_buf,
                        "Failed to reload snapshot over SysExt XPC",
                    )));
                }
                Ok(())
            });
        }
        #[cfg(not(target_os = "macos"))]
        let _ = snapshot;
        let err = ControlError::Unsupported(
            "macOS Tier 1 SystemExtension not active or reachable over XPC",
        );
        self.status.last_error = Some(err.to_string());
        Err(err)
    }

    fn stop(&mut self) -> Result<(), ControlError> {
        #[cfg(not(target_arch = "wasm32"))]
        self.local_dns.stop();
        #[cfg(target_os = "macos")]
        if is_tier1_signed_bundle_present() {
            let mut err_buf = [0u8; 512];
            // SAFETY: Valid writable 512-byte error buffer.
            let _ = unsafe {
                adshield_macos_xpc_stop_protection(err_buf.as_mut_ptr().cast(), err_buf.len())
            };
        }
        self.status.running = false;
        self.status.https_mitm_active = false;
        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn prepare_local_dns_toggle(
        &mut self,
        resolver: Arc<adshield_dns::DnsResolver>,
    ) -> LocalDnsToggleAction {
        self.local_dns.prepare_toggle(resolver)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier1_eligibility_gate_requires_signed_bundle_active_sysext_and_live_xpc() {
        // P0 safety: signed `/Applications/AdShield.app` WITHOUT activated SysExt or live XPC
        // MUST return false so Tier 3 desktop proxy is NEVER hijacked!
        assert!(!evaluate_tier1_eligibility(true, false, false, false));
        assert!(!evaluate_tier1_eligibility(true, true, false, false));
        assert!(!evaluate_tier1_eligibility(true, false, true, false));
        assert!(!evaluate_tier1_eligibility(false, true, true, false));
        // Opt-out overrides even when active.
        assert!(!evaluate_tier1_eligibility(true, true, true, true));
        // Only eligible when ALL three checks succeed and not opted out.
        assert!(evaluate_tier1_eligibility(true, true, true, false));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn reload_delivers_the_staged_file_before_reporting_its_generation() {
        let folder =
            std::env::temp_dir().join(format!("adshield-handoff-test-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let stage = folder.join("rules.stage.bin");
        let flm = adshield_flm::FilterListManager::open_in_memory().unwrap();
        flm.replace_user_rules(&["||blocked.test^".into()]).unwrap();
        let first = flm.compile_snapshot_to_file(&stage).unwrap();
        let mut backend = MacOsNetExtBackend::new();
        backend.set_staged_snapshot_path(Some(stage.to_str().unwrap().into()));
        assert!(
            backend
                .reload_file(&first, |_| Err(ControlError::OperationFailed(
                    "denied".into()
                )))
                .is_err()
        );
        assert_eq!(backend.status().active_snapshot_generation, 0);
        assert!(backend.status().last_error.is_some());
        backend
            .reload_file(&first, |pinned| {
                let next = flm.compile_snapshot_to_file(&stage).unwrap();
                assert_ne!(next.generation, first.generation);
                let bytes = std::fs::read(pinned).unwrap();
                assert_eq!(
                    adshield_filter::RuleSnapshotView::open(&bytes)
                        .unwrap()
                        .header()
                        .generation,
                    first.generation
                );
                Ok(())
            })
            .unwrap();
        assert!(
            backend
                .reload_file(&first, |_| panic!("stale descriptor must not be sent"))
                .is_err()
        );
        assert_eq!(
            backend.status().active_snapshot_generation,
            first.generation
        );
        assert_eq!(backend.status().active_rule_count, 1);
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1);
        std::fs::remove_file(stage).unwrap();
        std::fs::remove_dir(folder).unwrap();
    }

    #[test]
    fn local_dev_and_test_environment_is_never_tier1_eligible() {
        assert!(!is_tier1_eligible());
        let mut backend = MacOsNetExtBackend::new();
        let cfg = ServiceConfig {
            protection_enabled: true,
            ..ServiceConfig::default()
        };
        assert!(matches!(
            backend.apply_config(&cfg),
            Err(ControlError::Unsupported(_))
        ));
    }
}
