//! Live Reconfiguration State Machine (aligned with Ch 12.5).
//!
//! Separates:
//! - **Lightweight rule hot-swap (`RuleHotSwap`)**: Swaps the immutable `mmap` snapshot with
//!   ZERO disruption to existing TCP/UDP connections.
//! - **Network/DNS/HTTPS/App reconfiguration (`NetReconfig`)**: Bumps `udp_epoch` so active
//!   QUIC/HTTP3 UDP flows close cleanly and reopen under the new policy, recomputes A/B/C
//!   `ComputedNeRuleSet`, and computes the exact delta of newly-added/removed filtered apps
//!   for optional pre-existing connection reset.

use std::{
    collections::HashSet,
    sync::atomic::{AtomicU64, Ordering},
};

use adshield_proto::ServiceConfig;
use adshield_proxy::{ComputedNeRuleSet, HostNetworkContext, compute_ne_rules};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

/// Observable state of the SysExt live reconfiguration state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReconfigState {
    Booting,
    Ready,
    RuleHotSwap,
    NetReconfigClosingUdp,
    NetReconfigApplyingNe,
    NetReconfigResettingExisting,
    NetChangeUpdating,
}

/// Actionable plan emitted by [`ReconfigStateMachine::apply_network_reconfig`] for the Swift
/// `NETransparentProxyProvider` shell to apply via `setTunnelNetworkSettings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconfigPlan {
    /// Incremented whenever UDP/QUIC flows must be closed so HTTP/3 negotiates under new policy.
    pub udp_epoch: u64,
    pub close_active_udp_flows: bool,
    pub ne_rules: ComputedNeRuleSet,
    /// Newly enabled app bundle IDs eligible for optional pre-existing connection reset.
    pub newly_filtered_bundle_ids: Vec<String>,
    pub state_after: ReconfigState,
}

/// Coordinates safe, lock-ordered state transitions between rule hot-swaps and full NE reconfigs.
#[derive(Debug)]
pub struct ReconfigStateMachine {
    state: Mutex<ReconfigState>,
    last_config: Mutex<ServiceConfig>,
    udp_epoch: AtomicU64,
}

impl ReconfigStateMachine {
    /// Initializes the state machine in [`ReconfigState::Booting`] and transitions to `Ready`
    /// once initial last-known-good artifacts are mounted.
    #[must_use]
    pub fn new(initial_config: ServiceConfig) -> Self {
        Self {
            state: Mutex::new(ReconfigState::Booting),
            last_config: Mutex::new(initial_config),
            udp_epoch: AtomicU64::new(1),
        }
    }

    /// Marks initial boot loading complete (`Booting -> Ready`).
    pub fn mark_ready(&self) {
        *self.state.lock() = ReconfigState::Ready;
    }

    /// Returns the current [`ReconfigState`].
    #[must_use]
    pub fn state(&self) -> ReconfigState {
        *self.state.lock()
    }

    /// Returns the current UDP/QUIC session epoch.
    #[must_use]
    pub fn udp_epoch(&self) -> u64 {
        self.udp_epoch.load(Ordering::Acquire)
    }

    /// Executes a lightweight rule-only hot-swap (`Ready -> RuleHotSwap -> Ready`) without
    /// bumping `udp_epoch` or dropping any active TCP/UDP connections.
    pub fn run_rule_hot_swap<F, T>(&self, swap_fn: F) -> T
    where
        F: FnOnce() -> T,
    {
        *self.state.lock() = ReconfigState::RuleHotSwap;
        let result = swap_fn();
        *self.state.lock() = ReconfigState::Ready;
        result
    }

    /// Computes a full network/DNS/HTTPS/app reconfiguration plan (`Ready -> CloseUdp -> ApplyNe -> Ready`).
    pub fn apply_network_reconfig(
        &self,
        new_cfg: &ServiceConfig,
        host_ctx: &HostNetworkContext,
    ) -> ReconfigPlan {
        let prev = self.last_config.lock().clone();

        let close_udp = prev.protection_enabled != new_cfg.protection_enabled
            || prev.https.enabled != new_cfg.https.enabled
            || prev.https.filter_http3 != new_cfg.https.filter_http3
            || prev.dns.enabled != new_cfg.dns.enabled
            || prev.dns.strip_h3_alpn != new_cfg.dns.strip_h3_alpn
            || prev.network.force_udp != new_cfg.network.force_udp;

        if close_udp {
            *self.state.lock() = ReconfigState::NetReconfigClosingUdp;
            self.udp_epoch.fetch_add(1, Ordering::AcqRel);
        }

        *self.state.lock() = ReconfigState::NetReconfigApplyingNe;
        let ne_rules = compute_ne_rules(new_cfg, host_ctx);

        let prev_enabled_apps: HashSet<String> = prev
            .apps
            .filtered_apps
            .iter()
            .filter(|a| a.enabled)
            .map(|a| a.bundle_id.to_ascii_lowercase())
            .collect();
        let newly_filtered_bundle_ids: Vec<String> = new_cfg
            .apps
            .filtered_apps
            .iter()
            .filter(|a| a.enabled && !prev_enabled_apps.contains(&a.bundle_id.to_ascii_lowercase()))
            .map(|a| a.bundle_id.clone())
            .collect();

        if !newly_filtered_bundle_ids.is_empty() {
            *self.state.lock() = ReconfigState::NetReconfigResettingExisting;
        }

        *self.last_config.lock() = new_cfg.clone();
        *self.state.lock() = ReconfigState::Ready;

        ReconfigPlan {
            udp_epoch: self.udp_epoch.load(Ordering::Acquire),
            close_active_udp_flows: close_udp,
            ne_rules,
            newly_filtered_bundle_ids,
            state_after: ReconfigState::Ready,
        }
    }

    /// Handles a dynamic OS network change event (`SCDynamicStore` Wi-Fi / VPN / DNS / proxy shift)
    /// without unnecessarily closing unrelated UDP flows.
    pub fn apply_host_network_change(&self, host_ctx: &HostNetworkContext) -> ComputedNeRuleSet {
        *self.state.lock() = ReconfigState::NetChangeUpdating;
        let cfg = self.last_config.lock().clone();
        let rules = compute_ne_rules(&cfg, host_ctx);
        *self.state.lock() = ReconfigState::Ready;
        rules
    }
}
