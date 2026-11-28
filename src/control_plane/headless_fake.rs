//! In-memory fake [`ControlPlaneBackend`] used under headless `nsh test` and unit tests.

#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;

use adshield_proto::{ControlError, RuntimeStatus, RuntimeTier, ServiceConfig, SnapshotDescriptor};

use crate::control_plane::ControlPlaneBackend;
#[cfg(not(target_arch = "wasm32"))]
use crate::control_plane::{LocalDnsSlot, LocalDnsToggleAction};

/// Deterministic fake control-plane backend that never touches OS network settings.
#[derive(Debug)]
pub struct HeadlessControlPlaneFake {
    status: RuntimeStatus,
    last_config: Option<ServiceConfig>,
    #[cfg(not(target_arch = "wasm32"))]
    local_dns: LocalDnsSlot,
}

impl Default for HeadlessControlPlaneFake {
    fn default() -> Self {
        Self::new()
    }
}

impl HeadlessControlPlaneFake {
    /// Creates an idle headless fake backend.
    #[must_use]
    pub const fn new() -> Self {
        Self::for_tier(RuntimeTier::HeadlessFake)
    }

    /// Creates an idle fake/in-memory control-plane tracker reporting `tier`.
    #[must_use]
    pub const fn for_tier(tier: RuntimeTier) -> Self {
        Self {
            status: RuntimeStatus::idle(tier),
            last_config: None,
            #[cfg(not(target_arch = "wasm32"))]
            local_dns: LocalDnsSlot::new(),
        }
    }

    /// Returns the most recently applied [`ServiceConfig`], if any.
    #[must_use]
    pub const fn last_config(&self) -> Option<&ServiceConfig> {
        self.last_config.as_ref()
    }
}

impl ControlPlaneBackend for HeadlessControlPlaneFake {
    fn tier(&self) -> RuntimeTier {
        self.status.tier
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
        self.last_config = Some(cfg.clone());
        self.status.running = cfg.protection_enabled;
        self.status.https_mitm_active = cfg.protection_enabled && cfg.https.enabled;
        self.status.last_error = None;
        Ok(self.status())
    }

    fn reload_snapshot(&mut self, snapshot: &SnapshotDescriptor) -> Result<(), ControlError> {
        if snapshot.blake3_hex.len() != 64 {
            return Err(ControlError::SnapshotIntegrity(
                "expected 64-char BLAKE3 hex digest".to_owned(),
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
