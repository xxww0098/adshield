//! Tier 3 zero-privilege desktop control-plane backend (System Proxy + Local UDP/TCP DNS).

use adshield_proto::{ControlError, RuntimeStatus, RuntimeTier, ServiceConfig, SnapshotDescriptor};

use crate::control_plane::ControlPlaneBackend;

/// Tracks Tier 3 zero-privilege desktop proxy/DNS status and snapshot generations.
#[derive(Debug)]
pub struct DesktopProxyBackend {
    status: RuntimeStatus,
}

impl Default for DesktopProxyBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl DesktopProxyBackend {
    /// Creates an idle Tier 3 desktop proxy backend state tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            status: RuntimeStatus::idle(RuntimeTier::DesktopSystemProxy),
        }
    }

    /// Updates bound listener addresses reported by the live desktop servers.
    pub fn set_endpoints(
        &mut self,
        proxy_addr: Option<String>,
        dns_addr: Option<String>,
        chained_upstream: Option<String>,
    ) {
        self.status.local_proxy_addr = proxy_addr;
        self.status.local_dns_addr = dns_addr;
        self.status.chained_upstream_proxy = chained_upstream;
    }
}

impl ControlPlaneBackend for DesktopProxyBackend {
    fn tier(&self) -> RuntimeTier {
        RuntimeTier::DesktopSystemProxy
    }

    fn status(&self) -> RuntimeStatus {
        self.status.clone()
    }

    fn apply_config(&mut self, cfg: &ServiceConfig) -> Result<RuntimeStatus, ControlError> {
        self.status.running = cfg.protection_enabled;
        self.status.https_mitm_active = cfg.protection_enabled && cfg.https.enabled;
        self.status.last_error = None;
        Ok(self.status.clone())
    }

    fn reload_snapshot(&mut self, snapshot: &SnapshotDescriptor) -> Result<(), ControlError> {
        self.status.active_snapshot_generation = snapshot.generation;
        self.status.active_rule_count = usize::try_from(snapshot.rule_count).unwrap_or(usize::MAX);
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ControlError> {
        self.status.running = false;
        self.status.https_mitm_active = false;
        Ok(())
    }
}
