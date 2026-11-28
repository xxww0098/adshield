//! Structured real-time filtering telemetry events aligned with Ch 11.8 (`ANRequestProcessedEvent`).

use serde::{Deserialize, Serialize};

use crate::flags::{ResourceTypeFlags, RuleTypeFlags};

/// Transport / application protocol observed for a filtering event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EventProtocol {
    DnsUdp,
    DnsTcp,
    Doh,
    Http1,
    Http2,
    Http3,
    Tls,
    RawTcp,
    RawUdp,
}

/// Outcome taken by the filtering pipeline for a request or connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EventAction {
    Blocked,
    Allowed,
    Modified,
    Redirected,
    CnameBlocked,
    Failed,
}

/// Reference to a single rule applied during request or response evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedRuleRef {
    pub raw: String,
    pub list_id: String,
    pub rule_types: RuleTypeFlags,
}

/// Unified filtering event streamed from SysExt / proxy / DNS resolver to the NSH Activity UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilteringEvent {
    pub session_id: u64,
    pub request_id: u64,
    pub timestamp_ms: u64,
    pub app_name: Option<String>,
    pub process_id: Option<u32>,
    pub remote_addr: String,
    pub remote_port: u16,
    pub protocol: EventProtocol,
    pub domain: String,
    pub url_path: Option<String>,
    pub resource_type: ResourceTypeFlags,
    pub third_party: bool,
    pub action: EventAction,
    pub applied_rules: Vec<AppliedRuleRef>,
    pub stealth_flags: u32,
    pub outbound_proxy_used: bool,
    pub elapsed_us: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}
