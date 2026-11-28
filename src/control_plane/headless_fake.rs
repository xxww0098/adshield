//! In-memory fake [`ControlPlaneBackend`] used under headless `nsh test` and unit tests.

use adshield_proto::{ControlError, RuntimeStatus, RuntimeTier, ServiceConfig, SnapshotDescriptor};

use crate::control_plane::ControlPlaneBackend;

/// Deterministic fake control-plane backend that never touches OS network settings.
#[derive(Debug)]
pub struct HeadlessControlPlaneFake {
    status: RuntimeStatus,
    last_config: Option<ServiceConfig>,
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
        Self {
            status: RuntimeStatus::idle(RuntimeTier::HeadlessFake),
            last_config: None,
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
        RuntimeTier::HeadlessFake
    }

    fn status(&self) -> RuntimeStatus {
        self.status.clone()
    }

    fn apply_config(&mut self, cfg: &ServiceConfig) -> Result<RuntimeStatus, ControlError> {
        self.last_config = Some(cfg.clone());
        self.status.running = cfg.protection_enabled;
        self.status.https_mitm_active = cfg.protection_enabled && cfg.https.enabled;
        self.status.last_error = None;
        Ok(self.status.clone())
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
        self.status.running = false;
        self.status.https_mitm_active = false;
        Ok(())
    }
}
