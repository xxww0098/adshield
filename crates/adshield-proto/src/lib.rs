//! `adshield-proto`: Zero-heavy-dependency shared contracts across all AdShield crates and targets
//! (macOS SysExt, Helper daemon, Native Messaging host, desktop UI, iOS, Android, and Web/WASM).

pub mod config;
pub mod event;
pub mod flags;
pub mod ipc;
pub mod util;

pub use crate::{
    config::{
        AntiDpiConfig, AntiDpiSplitStrategy, AppFilterConfig, DEFAULT_DNS_EXCLUDE_APPS,
        DEFAULT_FALLBACK_DOMAINS, DEFAULT_NE_EXCLUDE_DOMAINS, DEFAULT_SYSTEM_PROXY_PORT,
        DiagnosticsConfig, DnsBlockModeConfig, DnsServiceConfig, FilteredAppEntry,
        HttpsServiceConfig, LocalParentalConfig, NetworkScopeConfig, OutboundProxyConfig,
        OutboundProxyKind, SERVICE_CONFIG_SCHEMA_VERSION, ServiceConfig, StealthAndAntiDpiConfig,
        TcpKeepaliveConfig, UpstreamProxy,
    },
    event::{AppliedRuleRef, EventAction, EventProtocol, FilteringEvent},
    flags::{ResourceTypeFlags, RuleTypeFlags},
    ipc::{
        ControlCommand, ControlError, ControlResponse, IPC_PROTOCOL_MAJOR, IPC_PROTOCOL_MINOR,
        RuntimeStatus, RuntimeTier, SnapshotDescriptor, XpcHandshake,
    },
    util::{
        fnv1a_64, hex_encode, hex_encode_upper, is_local_or_private_host, is_loopback_host,
        is_private_or_link_local, parse_authority_host_port, parse_socket_with_default_port,
        wildcard_glob_matches, wildcard_star_matches,
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_service_config_is_zero_ca_and_pure_byol() {
        let cfg = ServiceConfig::default();
        assert_eq!(cfg.schema_version, SERVICE_CONFIG_SCHEMA_VERSION);
        assert!(!cfg.protection_enabled);
        // Layer 1 zero-CA baseline: HTTPS MITM must default to off until explicit Layer 2 consent.
        assert!(!cfg.https.enabled);
        assert!(!cfg.diagnostics.har_recording_enabled);
        assert!(!cfg.parental.enabled);
        assert!(!cfg.dns.fallback_domains.is_empty());
        assert!(cfg.network.exclude_domains.iter().any(|d| d == "apple.com"));

        let json = serde_json::to_string(&cfg).expect("serialize ServiceConfig");
        let back: ServiceConfig = serde_json::from_str(&json).expect("deserialize ServiceConfig");
        assert_eq!(back, cfg);
    }

    #[test]
    fn rule_and_resource_bitmasks_match_spec_positions() {
        assert_eq!(RuleTypeFlags::WHITELIST.bits(), 0x2);
        assert_eq!(RuleTypeFlags::URL_BLOCK.bits(), 0x400);
        assert_eq!(RuleTypeFlags::URL_TRANSFORM.bits(), 0x800_0000);
        assert_eq!(RuleTypeFlags::ALL_23_COUNT, 23);

        let combined = RuleTypeFlags::URL_BLOCK
            .union(RuleTypeFlags::STEALTH)
            .union(RuleTypeFlags::REMOVE_PARAM);
        assert!(combined.contains(RuleTypeFlags::URL_BLOCK));
        assert!(combined.contains(RuleTypeFlags::REMOVE_PARAM));
        assert!(!combined.contains(RuleTypeFlags::CSP));

        assert_eq!(ResourceTypeFlags::OTHER.bits(), 0x1);
        assert_eq!(ResourceTypeFlags::SCRIPT.bits(), 0x4);
        assert_eq!(ResourceTypeFlags::SUBDOCUMENT.bits(), 0x800);
        assert_eq!(ResourceTypeFlags::ALL_12_COUNT, 12);
    }

    #[test]
    fn handshake_compatibility_uses_semantic_major_version() {
        let local = XpcHandshake::current("com.adshield.app");
        let newer_minor = XpcHandshake {
            protocol_major: IPC_PROTOCOL_MAJOR,
            protocol_minor: IPC_PROTOCOL_MINOR + 3,
            client_id: "com.adshield.app.nm".to_owned(),
            app_version: "0.1.0".to_owned(),
        };
        let incompatible = XpcHandshake {
            protocol_major: IPC_PROTOCOL_MAJOR + 1,
            protocol_minor: 0,
            client_id: "com.adshield.app".to_owned(),
            app_version: "1.0.0".to_owned(),
        };

        assert!(local.is_compatible_with(&newer_minor));
        assert!(!local.is_compatible_with(&incompatible));
    }

    #[test]
    fn filtering_event_round_trips_json() {
        let ev = FilteringEvent {
            session_id: 42,
            request_id: 1001,
            timestamp_ms: 1_760_000_000_000,
            app_name: Some("Safari".to_owned()),
            process_id: Some(9876),
            remote_addr: "93.184.216.34".to_owned(),
            remote_port: 443,
            protocol: EventProtocol::Http2,
            domain: "tracker.example.invalid".to_owned(),
            url_path: Some("/pixel.js".to_owned()),
            resource_type: ResourceTypeFlags::SCRIPT,
            third_party: true,
            action: EventAction::Blocked,
            applied_rules: vec![AppliedRuleRef {
                raw: "||tracker.example.invalid^$script,third-party".to_owned(),
                list_id: "user-sub".to_owned(),
                rule_types: RuleTypeFlags::URL_BLOCK,
            }],
            stealth_flags: 0,
            outbound_proxy_used: true,
            elapsed_us: 320,
            bytes_sent: 0,
            bytes_received: 0,
        };

        let encoded = serde_json::to_string(&ev).expect("serialize event");
        let decoded: FilteringEvent = serde_json::from_str(&encoded).expect("deserialize event");
        assert_eq!(decoded, ev);
    }
}
