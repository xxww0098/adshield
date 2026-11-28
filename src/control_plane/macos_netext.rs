//! macOS Tier 1 (`NETransparentProxyProvider` System Extension + `SMAppService` Helper)
//! eligibility probe, `SCDynamicStore` DNS query helper, and control-plane backend adapter.

#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;

use adshield_proto::{ControlError, RuntimeStatus, RuntimeTier, ServiceConfig, SnapshotDescriptor};

use crate::control_plane::ControlPlaneBackend;
#[cfg(not(target_arch = "wasm32"))]
use crate::control_plane::{LocalDnsSlot, LocalDnsToggleAction};

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn adshield_macos_probe_tier1_signing() -> bool;
    fn adshield_macos_copy_system_dns_json(out_buf: *mut std::ffi::c_char, out_cap: usize)
    -> usize;
}

/// Returns `true` only when running on macOS inside a Developer ID signed, Hardened Runtime
/// `/Applications/AdShield.app` bundle that embeds the NetworkExtension System Extension.
///
/// Unsigned local development runs (`./dev.sh`, `cargo run`, `nsh test`) automatically return
/// `false` so AdShield seamlessly selects Tier 3 (zero-privilege system proxy + local DNS).
#[must_use]
pub fn is_tier1_eligible() -> bool {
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

/// Queries active non-loopback macOS system DNS server IP strings via `SCDynamicStore`.
/// Returns an empty vector on non-macOS hosts or when unavailable.
#[must_use]
pub fn query_macos_system_dns_servers() -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        let mut buf = [0u8; 4096];
        // SAFETY: `buf` is a valid writable 4096-byte buffer; C bridge writes at most `buf.len() - 1`
        // UTF-8 JSON bytes plus a NUL terminator and returns the written byte count.
        let written = unsafe {
            adshield_macos_copy_system_dns_json(buf.as_mut_ptr().cast(), buf.len())
        };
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
            #[cfg(not(target_arch = "wasm32"))]
            local_dns: LocalDnsSlot::new(),
        }
    }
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
                "macOS Tier 1 requires Developer ID signed /Applications/AdShield.app with embedded SystemExtension",
            ));
        }
        self.status.running = cfg.protection_enabled;
        self.status.https_mitm_active = cfg.protection_enabled && cfg.https.enabled;
        self.status.last_error = None;
        Ok(self.status.clone())
    }

    fn reload_snapshot(&mut self, snapshot: &SnapshotDescriptor) -> Result<(), ControlError> {
        if !is_tier1_eligible() {
            return Err(ControlError::Unsupported(
                "macOS Tier 1 SystemExtension not installed",
            ));
        }
        self.status.active_snapshot_generation = snapshot.generation;
        self.status.active_rule_count = usize::try_from(snapshot.rule_count).unwrap_or(usize::MAX);
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ControlError> {
        #[cfg(not(target_arch = "wasm32"))]
        self.local_dns.stop();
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
