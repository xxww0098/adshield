//! Optional cross-platform Tier 2 Desktop TUN control-plane backend foundation
//! (Linux `/dev/net/tun`, Windows Wintun, or optional macOS `utun`).
//!
//! Uses a configurable IPv4 Fake-DNS pool defaulting to `100.127.0.0/16` (upper RFC 6598 space)
//! so it never collides with Clash / Mihomo's `198.18.0.0/15` (`198.18.0.0..=198.19.255.255`) pool.

use std::{
    collections::{HashMap, VecDeque},
    net::Ipv4Addr,
};

use adshield_proto::{ControlError, RuntimeStatus, RuntimeTier, ServiceConfig, SnapshotDescriptor};

use crate::control_plane::ControlPlaneBackend;

/// Default Fake-DNS CIDR allocated for Tier 2 Desktop TUN mode (`100.127.0.0/16`).
pub const DEFAULT_TUN_FAKE_DNS_CIDR: &str = "100.127.0.0/16";

/// Parsed IPv4 CIDR range for Fake-DNS virtual address allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Cidr {
    pub network: u32,
    pub prefix_len: u8,
}

impl Ipv4Cidr {
    /// Parses an IPv4 CIDR literal (e.g. `"198.19.0.0/16"`).
    ///
    /// Rejects prefix lengths `< 8` or `> 28` so at least 14 usable host addresses exist.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidConfig`] when the CIDR string is malformed or too narrow.
    pub fn parse(raw: &str) -> Result<Self, ControlError> {
        let trimmed = raw.trim();
        let (ip_str, prefix_str) = trimmed.split_once('/').ok_or_else(|| {
            ControlError::InvalidConfig(format!("invalid Fake-DNS CIDR `{trimmed}`"))
        })?;
        let ip: Ipv4Addr = ip_str.parse().map_err(|_| {
            ControlError::InvalidConfig(format!("invalid IPv4 address in CIDR `{trimmed}`"))
        })?;
        let prefix_len: u8 = prefix_str.parse().map_err(|_| {
            ControlError::InvalidConfig(format!("invalid prefix length in CIDR `{trimmed}`"))
        })?;
        if !(8..=28).contains(&prefix_len) {
            return Err(ControlError::InvalidConfig(format!(
                "Fake-DNS CIDR prefix /{prefix_len} out of safe range /8../28"
            )));
        }
        let mask = u32::MAX.checked_shl(u32::from(32 - prefix_len)).unwrap_or(0);
        Ok(Self {
            network: u32::from(ip) & mask,
            prefix_len,
        })
    }

    /// Number of usable host slots inside this CIDR (excluding network and broadcast addresses).
    #[must_use]
    pub const fn host_capacity(self) -> u32 {
        let total = 1u32 << (32 - self.prefix_len);
        total.saturating_sub(2)
    }

    /// Returns `true` if `ip` falls inside this CIDR.
    #[must_use]
    pub fn contains(self, ip: Ipv4Addr) -> bool {
        let mask = u32::MAX
            .checked_shl(u32::from(32 - self.prefix_len))
            .unwrap_or(0);
        (u32::from(ip) & mask) == self.network
    }

    /// Returns `true` when this CIDR overlaps Clash / Mihomo's `198.18.0.0/15` (`198.18.0.0..=198.19.255.255`) pool.
    #[must_use]
    pub const fn overlaps_clash_default_198_18(self) -> bool {
        let clash_start = u32::from_be_bytes([198, 18, 0, 0]);
        let clash_end = u32::from_be_bytes([198, 19, 255, 255]);
        let size = 1u32 << (32 - self.prefix_len);
        let self_end = self.network.saturating_add(size - 1);
        self.network <= clash_end && clash_start <= self_end
    }
}

/// Deterministic, bounded Fake-DNS IPv4 mapping pool used by Tier 2 Desktop TUN mode.
#[derive(Debug)]
pub struct FakeDnsPool {
    cidr: Ipv4Cidr,
    next_offset: u32,
    max_entries: usize,
    domain_to_ip: HashMap<String, Ipv4Addr>,
    ip_to_domain: HashMap<Ipv4Addr, String>,
    lru_order: VecDeque<(String, Ipv4Addr)>,
}

impl FakeDnsPool {
    /// Creates a new [`FakeDnsPool`] from `cidr` capped to `max_entries` live mappings.
    #[must_use]
    pub fn new(cidr: Ipv4Cidr, max_entries: usize) -> Self {
        let cap = max_entries.clamp(16, usize::try_from(cidr.host_capacity()).unwrap_or(65_534));
        Self {
            cidr,
            next_offset: 1,
            max_entries: cap,
            domain_to_ip: HashMap::new(),
            ip_to_domain: HashMap::new(),
            lru_order: VecDeque::new(),
        }
    }

    /// Returns the active [`Ipv4Cidr`].
    #[must_use]
    pub const fn cidr(&self) -> Ipv4Cidr {
        self.cidr
    }

    /// Returns the existing or newly allocated virtual IPv4 address for `domain`.
    pub fn allocate(&mut self, domain: &str) -> Ipv4Addr {
        let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(&existing) = self.domain_to_ip.get(&normalized) {
            return existing;
        }

        if self.domain_to_ip.len() >= self.max_entries
            && let Some((old_domain, old_ip)) = self.lru_order.pop_front()
        {
            self.domain_to_ip.remove(&old_domain);
            self.ip_to_domain.remove(&old_ip);
        }

        let capacity = self.cidr.host_capacity().max(1);
        let ip = Ipv4Addr::from(self.cidr.network + self.next_offset);
        self.next_offset = (self.next_offset % capacity) + 1;

        if let Some(prev_domain) = self.ip_to_domain.insert(ip, normalized.clone()) {
            self.domain_to_ip.remove(&prev_domain);
        }
        self.domain_to_ip.insert(normalized.clone(), ip);
        self.lru_order.push_back((normalized, ip));
        ip
    }

    /// Reverse-resolves a Fake-DNS virtual IPv4 address back to its original hostname.
    #[must_use]
    pub fn lookup_domain(&self, ip: Ipv4Addr) -> Option<&str> {
        self.ip_to_domain.get(&ip).map(String::as_str)
    }

    /// Number of active domain-to-Fake-IP mappings.
    #[must_use]
    pub fn len(&self) -> usize {
        self.domain_to_ip.len()
    }

    /// Returns `true` when no Fake-DNS entries are currently allocated.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.domain_to_ip.is_empty()
    }
}

/// Checks whether the current desktop host exposes a user-space TUN device surface.
#[must_use]
pub fn has_desktop_tun_device() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::path::Path::new("/dev/net/tun").exists()
    }
    #[cfg(target_os = "macos")]
    {
        // macOS always ships kernel `utun` sockets (requiring root / NetworkExtension privilege).
        true
    }
    #[cfg(target_os = "windows")]
    {
        // Wintun DLL can be loaded dynamically when elevated on Windows.
        true
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

/// Tier 2 Desktop TUN control-plane backend (`smoltcp` / user-space TUN foundation).
#[derive(Debug)]
pub struct DesktopTunBackend {
    status: RuntimeStatus,
    fake_dns: FakeDnsPool,
}

impl Default for DesktopTunBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl DesktopTunBackend {
    /// Creates an idle [`DesktopTunBackend`] seeded with [`DEFAULT_TUN_FAKE_DNS_CIDR`].
    #[must_use]
    pub fn new() -> Self {
        let cidr = Ipv4Cidr::parse(DEFAULT_TUN_FAKE_DNS_CIDR)
            .expect("DEFAULT_TUN_FAKE_DNS_CIDR must be valid");
        Self {
            status: RuntimeStatus::idle(RuntimeTier::DesktopTun),
            fake_dns: FakeDnsPool::new(cidr, 4096),
        }
    }

    /// Mutable access to the Fake-DNS pool for DNS interception and reverse SNI lookup.
    pub fn fake_dns_mut(&mut self) -> &mut FakeDnsPool {
        &mut self.fake_dns
    }

    /// Read-only access to the Fake-DNS pool.
    #[must_use]
    pub const fn fake_dns(&self) -> &FakeDnsPool {
        &self.fake_dns
    }
}

impl ControlPlaneBackend for DesktopTunBackend {
    fn tier(&self) -> RuntimeTier {
        RuntimeTier::DesktopTun
    }

    fn status(&self) -> RuntimeStatus {
        self.status.clone()
    }

    fn apply_config(&mut self, cfg: &ServiceConfig) -> Result<RuntimeStatus, ControlError> {
        let cidr = Ipv4Cidr::parse(&cfg.network.tun_fake_dns_cidr)?;
        if cidr != self.fake_dns.cidr() {
            self.fake_dns = FakeDnsPool::new(cidr, 4096);
        }
        self.status.running = cfg.protection_enabled;
        self.status.https_mitm_active = cfg.protection_enabled && cfg.https.enabled;
        self.status.last_error = None;
        Ok(self.status.clone())
    }

    fn reload_snapshot(&mut self, snapshot: &SnapshotDescriptor) -> Result<(), ControlError> {
        if snapshot.blake3_hex.len() != 64 {
            return Err(ControlError::SnapshotIntegrity(
                "expected 64-char hex BLAKE3 digest".to_owned(),
            ));
        }
        self.status.active_snapshot_generation = snapshot.generation;
        self.status.active_rule_count = usize::try_from(snapshot.rule_count).unwrap_or(0);
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ControlError> {
        self.status.running = false;
        self.status.https_mitm_active = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_fake_dns_cidr_avoids_clash_198_18_and_round_trips_mappings() {
        let default_cidr = Ipv4Cidr::parse(DEFAULT_TUN_FAKE_DNS_CIDR).expect("default cidr");
        assert!(!default_cidr.overlaps_clash_default_198_18());

        let clash_cidr_low = Ipv4Cidr::parse("198.18.0.0/16").expect("clash cidr low");
        assert!(clash_cidr_low.overlaps_clash_default_198_18());
        let clash_cidr_high = Ipv4Cidr::parse("198.19.0.0/16").expect("clash cidr high");
        assert!(clash_cidr_high.overlaps_clash_default_198_18());

        let mut pool = FakeDnsPool::new(default_cidr, 64);
        let ip1 = pool.allocate("Tracker.Example.TEST.");
        let ip2 = pool.allocate("tracker.example.test");
        assert_eq!(ip1, ip2);
        assert!(default_cidr.contains(ip1));
        assert_eq!(pool.lookup_domain(ip1), Some("tracker.example.test"));

        let ip3 = pool.allocate("api.example.com");
        assert_ne!(ip1, ip3);
        assert_eq!(pool.len(), 2);
    }

    #[test]
    fn desktop_tun_backend_validates_cidr_and_tracks_lifecycle() {
        let mut backend = DesktopTunBackend::new();
        assert_eq!(backend.tier(), RuntimeTier::DesktopTun);
        assert!(!backend.status().running);

        let mut bad_cfg = ServiceConfig::default();
        bad_cfg.network.tun_fake_dns_cidr = "not-a-cidr".to_owned();
        assert!(matches!(
            backend.apply_config(&bad_cfg),
            Err(ControlError::InvalidConfig(_))
        ));

        let mut good_cfg = ServiceConfig {
            protection_enabled: true,
            ..ServiceConfig::default()
        };
        good_cfg.network.tun_fake_dns_cidr = "198.19.0.0/16".to_owned();
        let st = backend.apply_config(&good_cfg).expect("apply config");
        assert!(st.running);
        assert!(!st.https_mitm_active);

        backend
            .reload_snapshot(&SnapshotDescriptor {
                generation: 9,
                blake3_hex: "b".repeat(64),
                byte_len: 1024,
                rule_count: 55,
            })
            .expect("reload snapshot");
        assert_eq!(backend.status().active_snapshot_generation, 9);
        assert_eq!(backend.status().active_rule_count, 55);

        backend.stop().expect("stop");
        assert!(!backend.status().running);
    }
}
