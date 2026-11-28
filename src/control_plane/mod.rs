//! Platform-agnostic control-plane backend abstraction bridging the NSH UI controller
//! to macOS Tier 1 (`NETransparentProxyProvider`), desktop Tier 3 (zero-privilege system proxy),
//! mobile VPN bridges, and headless `nsh test` fakes.

pub mod desktop_proxy;
pub mod desktop_tun;
pub mod headless_fake;
pub mod macos_netext;

use adshield_proto::{ControlError, RuntimeStatus, RuntimeTier, ServiceConfig, SnapshotDescriptor};

/// Unified lifecycle contract for AdShield's active data-plane backend.
pub trait ControlPlaneBackend {
    /// Returns the runtime tier represented by this backend.
    fn tier(&self) -> RuntimeTier;

    /// Returns the latest observed status snapshot.
    fn status(&self) -> RuntimeStatus;

    /// Validates and applies a full configuration update.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if the backend is unavailable or rejects the configuration.
    fn apply_config(&mut self, cfg: &ServiceConfig) -> Result<RuntimeStatus, ControlError>;

    /// Triggers a lightweight, zero-downtime filter snapshot swap.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if integrity verification or reload fails.
    fn reload_snapshot(&mut self, snapshot: &SnapshotDescriptor) -> Result<(), ControlError>;

    /// Stops the active data-plane protection cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if stopping fails.
    fn stop(&mut self) -> Result<(), ControlError>;
}

/// Selects the optimal runtime tier for the current host OS, bundle signing context, and test harness.
#[must_use]
pub fn detect_preferred_tier(is_desktop: bool, is_mobile: bool, is_headless: bool) -> RuntimeTier {
    if is_headless {
        return RuntimeTier::HeadlessFake;
    }
    if is_mobile {
        return RuntimeTier::MobileVpn;
    }
    if is_desktop {
        if macos_netext::is_tier1_eligible() {
            return RuntimeTier::MacOsNetExt;
        }
        return RuntimeTier::DesktopSystemProxy;
    }
    RuntimeTier::DesktopSystemProxy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_headless_fake_under_test_and_mobile_on_mobile() {
        assert_eq!(
            detect_preferred_tier(true, false, true),
            RuntimeTier::HeadlessFake
        );
        assert_eq!(
            detect_preferred_tier(false, true, false),
            RuntimeTier::MobileVpn
        );
    }

    #[test]
    fn headless_fake_backend_tracks_config_and_snapshot_generation() {
        let mut fake = headless_fake::HeadlessControlPlaneFake::new();
        assert_eq!(fake.tier(), RuntimeTier::HeadlessFake);
        assert!(!fake.status().running);

        let cfg = ServiceConfig {
            protection_enabled: true,
            ..ServiceConfig::default()
        };
        let status = fake.apply_config(&cfg).expect("apply config");
        assert!(status.running);
        assert!(!status.https_mitm_active);

        let snap = SnapshotDescriptor {
            generation: 3,
            blake3_hex: "a".repeat(64),
            byte_len: 4096,
            rule_count: 120,
        };
        fake.reload_snapshot(&snap).expect("reload snapshot");
        assert_eq!(fake.status().active_snapshot_generation, 3);
        assert_eq!(fake.status().active_rule_count, 120);

        fake.stop().expect("stop");
        assert!(!fake.status().running);
    }
}
