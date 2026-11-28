//! Runtime tier descriptors, IPC semantic version handshake, snapshot metadata,
//! and XPC / control-plane command contracts.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::ServiceConfig;

/// Semantic major version of the AdShield local IPC / XPC protocol.
///
/// Replaces build-number pinning (`CFBundleVersion`) so compatible minor updates do not
/// break communication between the NSH app, SysExt, Helper daemon, and `adshield-nm`.
pub const IPC_PROTOCOL_MAJOR: u16 = 1;

/// Semantic minor version of the AdShield local IPC / XPC protocol.
pub const IPC_PROTOCOL_MINOR: u16 = 0;

/// Active data-plane execution tier selected for the current host OS and signing context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuntimeTier {
    /// macOS signed Developer ID System Extension (`NETransparentProxyProvider`) + `SMAppService` Helper.
    MacOsNetExt,
    /// Linux / Windows (or optional macOS) user-space `smoltcp` TUN transparent engine.
    DesktopTun,
    /// Zero-privilege desktop System Proxy + Local UDP/TCP DNS (default for `./dev.sh` and unsigned builds).
    DesktopSystemProxy,
    /// Mobile native host bridge (iOS `NEPacketTunnelProvider` / Android `VpnService`).
    MobileVpn,
    /// Headless fake backend used by automated `nsh test` E2E runs.
    HeadlessFake,
}

impl RuntimeTier {
    /// Concise telemetry / diagnostic badge identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MacOsNetExt => "macos-netext-tier1",
            Self::DesktopTun => "desktop-tun-tier2",
            Self::DesktopSystemProxy => "desktop-proxy-tier3",
            Self::MobileVpn => "mobile-vpn",
            Self::HeadlessFake => "headless-fake",
        }
    }
}

/// Live status snapshot reported by any [`RuntimeTier`] backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeStatus {
    pub tier: RuntimeTier,
    pub running: bool,
    pub https_mitm_active: bool,
    pub active_snapshot_generation: u64,
    pub active_rule_count: usize,
    pub local_proxy_addr: Option<String>,
    pub local_dns_addr: Option<String>,
    pub chained_upstream_proxy: Option<String>,
    pub last_error: Option<String>,
}

impl RuntimeStatus {
    /// Returns an idle status record for a given runtime tier.
    #[must_use]
    pub const fn idle(tier: RuntimeTier) -> Self {
        Self {
            tier,
            running: false,
            https_mitm_active: false,
            active_snapshot_generation: 0,
            active_rule_count: 0,
            local_proxy_addr: None,
            local_dns_addr: None,
            chained_upstream_proxy: None,
            last_error: None,
        }
    }
}

/// Immutable compiled filter snapshot metadata exchanged over XPC / IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotDescriptor {
    pub generation: u64,
    pub blake3_hex: String,
    pub byte_len: u64,
    pub rule_count: u64,
}

/// Semantic version handshake exchanged immediately after `audit_token` code-signature validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XpcHandshake {
    pub protocol_major: u16,
    pub protocol_minor: u16,
    pub client_id: String,
    pub app_version: String,
}

impl XpcHandshake {
    /// Builds a handshake banner using the compiled IPC protocol version.
    #[must_use]
    pub fn current(client_id: impl Into<String>) -> Self {
        Self {
            protocol_major: IPC_PROTOCOL_MAJOR,
            protocol_minor: IPC_PROTOCOL_MINOR,
            client_id: client_id.into(),
            app_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }

    /// Returns `true` when peers share the same semantic major protocol version.
    #[must_use]
    pub const fn is_compatible_with(&self, peer: &Self) -> bool {
        self.protocol_major == peer.protocol_major
    }
}

/// Control commands accepted by the macOS SysExt (`NEMachServiceName`) or local daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlCommand {
    Handshake(XpcHandshake),
    GetStatus,
    /// Full network / DNS / HTTPS reconfiguration (closes active UDP flows and refreshes NE rules).
    ApplyConfig(Box<ServiceConfig>),
    /// Lightweight zero-downtime rule reload from a staged read-only snapshot descriptor.
    ReloadSnapshot(SnapshotDescriptor),
    /// Fast pause / resume toggle (used by both the NSH UI and browser `adshield-nm`).
    SetProtectionEnabled(bool),
    /// Queries whether a URL/domain is currently filtered and why (for browser extensions).
    CheckUrlFiltered {
        url: String,
        app_id: Option<String>,
    },
    /// Appends or removes an allowlist/custom rule initiated from an isolated-world browser extension.
    UpdateUserRule {
        rule: String,
        add: bool,
    },
}

/// Control response returned over local IPC / XPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlResponse {
    HandshakeAck(XpcHandshake),
    Status(RuntimeStatus),
    Ack,
    UrlFiltered {
        filtered: bool,
        matched_rule: Option<String>,
        list_id: Option<String>,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Errors produced by control-plane backend lifecycle or IPC operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ControlError {
    #[error("unsupported runtime tier on this host: {0}")]
    Unsupported(&'static str),
    #[error("IPC protocol mismatch: local v{local_major}, peer v{peer_major}")]
    ProtocolMismatch { local_major: u16, peer_major: u16 },
    #[error("snapshot integrity error: {0}")]
    SnapshotIntegrity(String),
    #[error("backend unavailable: {0}")]
    Unavailable(String),
    #[error("configuration rejected: {0}")]
    InvalidConfig(String),
    #[error("backend operation failed: {0}")]
    OperationFailed(String),
}
