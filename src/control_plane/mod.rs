//! Platform-agnostic control-plane backend abstraction bridging the NSH UI controller
//! to macOS Tier 1 (`NETransparentProxyProvider`), desktop Tier 3 (zero-privilege system proxy),
//! mobile VPN bridges, and headless `nsh test` fakes.

pub mod desktop_proxy;
pub mod desktop_tun;
pub mod headless_fake;
pub mod macos_netext;

#[cfg(not(target_arch = "wasm32"))]
use std::{
    cell::OnceCell,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    rc::Rc,
    sync::Arc,
};

use adshield_proto::{ControlError, RuntimeStatus, RuntimeTier, ServiceConfig, SnapshotDescriptor};

/// Boxed future returned by desktop control-plane backends for asynchronous proxy takeover/restore.
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub type ProxySyncFuture =
    Pin<Box<dyn Future<Output = Option<Result<RuntimeStatus, (String, String)>>>>>;

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub type ProxyOwnershipFuture = Pin<Box<dyn Future<Output = Option<bool>>>>;

/// Deferred async work produced by toggling the standalone in-process local UDP DNS server.
#[cfg(not(target_arch = "wasm32"))]
pub enum LocalDnsToggleAction {
    Unsupported,
    Busy,
    Stopped(Pin<Box<dyn Future<Output = ()>>>),
    Starting(Pin<Box<dyn Future<Output = Result<String, String>>>>),
}

/// Preferred non-privileged loopback UDP/TCP port for the standalone local DNS proxy.
#[cfg(not(target_arch = "wasm32"))]
pub const PREFERRED_LOCAL_DNS_PORT: u16 = 5353;

#[cfg(not(target_arch = "wasm32"))]
async fn start_local_dns_with_preferred_port(
    preferred_port: u16,
    resolver: Arc<adshield_dns::DnsResolver>,
) -> Result<adshield_dns::LocalDnsServer, adshield_dns::DnsError> {
    match adshield_dns::LocalDnsServer::start(
        SocketAddr::from(([127, 0, 0, 1], preferred_port)),
        Arc::clone(&resolver),
    )
    .await
    {
        Ok(server) => Ok(server),
        Err(adshield_dns::DnsError::Io(ref err))
            if preferred_port != 0
                && matches!(
                    err.kind(),
                    std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                ) =>
        {
            tracing::info!(
                preferred_port,
                error = %err,
                "Preferred local DNS port unavailable; falling back to ephemeral loopback port"
            );
            adshield_dns::LocalDnsServer::start(SocketAddr::from(([127, 0, 0, 1], 0)), resolver)
                .await
        }
        Err(err) => Err(err),
    }
}

/// Shared lazy slot owning the optional in-process [`adshield_dns::LocalDnsServer`] across
/// desktop, headless test, and Tier 1 backends without duplicating toggle/stop logic.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Default)]
pub(crate) struct LocalDnsSlot {
    listener: Option<Rc<OnceCell<adshield_dns::LocalDnsServer>>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl LocalDnsSlot {
    pub(crate) const fn new() -> Self {
        Self { listener: None }
    }

    pub(crate) fn addr(&self) -> Option<String> {
        Some(self.listener.as_ref()?.get()?.local_addr().to_string())
    }

    pub(crate) fn stop(&mut self) {
        self.listener = None;
    }

    pub(crate) fn prepare_toggle(
        &mut self,
        resolver: Arc<adshield_dns::DnsResolver>,
    ) -> LocalDnsToggleAction {
        if let Some(listener) = &mut self.listener {
            // Only an outstanding start future holds a weak reference to this slot.
            let Some(cell) = Rc::get_mut(listener) else {
                return LocalDnsToggleAction::Busy;
            };
            if let Some(server) = cell.take() {
                return LocalDnsToggleAction::Stopped(Box::pin(server.stop()));
            }
        }

        let listener = Rc::new(OnceCell::new());
        let pending = Rc::downgrade(&listener);
        self.listener = Some(listener);
        LocalDnsToggleAction::Starting(Box::pin(async move {
            let cancelled = || "Local DNS start was cancelled".to_owned();
            if pending.strong_count() == 0 {
                return Err(cancelled());
            }
            let result =
                start_local_dns_with_preferred_port(PREFERRED_LOCAL_DNS_PORT, resolver).await;
            let listener = pending.upgrade().ok_or_else(cancelled)?;
            let server = result.map_err(|err| {
                tracing::error!(error = %err, "Failed to start local UDP DNS proxy");
                err.to_string()
            })?;
            Ok(listener.get_or_init(|| server).local_addr().to_string())
        }))
    }
}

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

    /// Installs OS termination hooks (e.g. `SIGTERM` / `SIGINT` proxy restore) when applicable.
    #[cfg(not(target_arch = "wasm32"))]
    fn install_exit_hooks(&self) {}

    /// Updates live desktop HTTP/HTTPS filter rules and config on an active proxy server.
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    fn set_http_rules(&mut self, _rules: Arc<adshield_proxy::HttpRuleIndex>, _cfg: &ServiceConfig) {
    }

    /// Synchronizes the active Root CA DER certificate (served at `/cert.cer`) into a live proxy backend.
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    fn set_root_ca_der(&mut self, _root_ca_der: Option<Vec<u8>>) {}

    /// Reads OS ownership of the current listener. A superseded observation returns no status.
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    fn observe_proxy_ownership(&self) -> Option<ProxyOwnershipFuture> {
        None
    }

    /// Prepares asynchronous desktop proxy start/reconfigure or stop/OS-restore work.
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    fn prepare_proxy_sync(
        &mut self,
        _enable: bool,
        _resolver: Arc<adshield_dns::DnsResolver>,
        _tls_engine: Arc<adshield_tls::TlsMitmEngine>,
        _cfg: ServiceConfig,
        _http_rules: Arc<adshield_proxy::HttpRuleIndex>,
    ) -> Option<ProxySyncFuture> {
        None
    }

    /// Prepares asynchronous start or stop of the standalone local UDP DNS server.
    #[cfg(not(target_arch = "wasm32"))]
    fn prepare_local_dns_toggle(
        &mut self,
        _resolver: Arc<adshield_dns::DnsResolver>,
    ) -> LocalDnsToggleAction {
        LocalDnsToggleAction::Unsupported
    }
}

/// Instantiates the canonical [`ControlPlaneBackend`] for the detected host environment.
#[must_use]
pub fn create_backend(
    is_desktop: bool,
    is_mobile: bool,
    is_headless: bool,
) -> Box<dyn ControlPlaneBackend> {
    let tier = detect_preferred_tier(is_desktop, is_mobile, is_headless);
    match tier {
        RuntimeTier::MacOsNetExt
            if cfg!(target_os = "macos") && macos_netext::is_tier1_eligible() =>
        {
            Box::new(macos_netext::MacOsNetExtBackend::new())
        }
        // Defensive P0 fallback: never construct an inactive Tier 1 stub if eligibility is false.
        RuntimeTier::MacOsNetExt | RuntimeTier::DesktopSystemProxy => Box::new(
            desktop_proxy::DesktopProxyBackend::new_with_tier(RuntimeTier::DesktopSystemProxy),
        ),
        RuntimeTier::DesktopTun => Box::new(desktop_tun::DesktopTunBackend::new()),
        RuntimeTier::HeadlessFake if is_desktop => {
            Box::new(desktop_proxy::DesktopProxyBackend::new_with_tier(tier))
        }
        RuntimeTier::MobileVpn | RuntimeTier::HeadlessFake => {
            Box::new(headless_fake::HeadlessControlPlaneFake::for_tier(tier))
        }
    }
}

/// Pure tier-selection decision helper enforcing P0 safety invariants:
/// headless tests always use `HeadlessFake`, mobile always uses `MobileVpn`, and desktop only
/// selects macOS Tier 1 when compiled for macOS AND `tier1_eligible` is explicitly `true`.
#[must_use]
pub const fn detect_preferred_tier_with_netext(
    is_desktop: bool,
    is_mobile: bool,
    is_headless: bool,
    tier1_eligible: bool,
) -> RuntimeTier {
    if is_headless {
        return RuntimeTier::HeadlessFake;
    }
    if is_mobile {
        return RuntimeTier::MobileVpn;
    }
    if is_desktop && cfg!(target_os = "macos") && tier1_eligible {
        return RuntimeTier::MacOsNetExt;
    }
    RuntimeTier::DesktopSystemProxy
}

/// Selects the optimal runtime tier for the current host OS, bundle signing context, and test harness.
#[must_use]
pub fn detect_preferred_tier(is_desktop: bool, is_mobile: bool, is_headless: bool) -> RuntimeTier {
    #[cfg(not(target_arch = "wasm32"))]
    let effective_headless = is_headless || crate::system_proxy::is_headless_fake();
    #[cfg(target_arch = "wasm32")]
    let effective_headless = is_headless;

    let tier1_eligible =
        !effective_headless && is_desktop && !is_mobile && macos_netext::is_tier1_eligible();
    detect_preferred_tier_with_netext(is_desktop, is_mobile, effective_headless, tier1_eligible)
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
    fn desktop_never_falls_into_inactive_tier1_stub_when_ineligible() {
        // P0 safety: whenever `tier1_eligible == false`, desktop MUST select Tier 3 system proxy.
        assert_eq!(
            detect_preferred_tier_with_netext(true, false, false, false),
            RuntimeTier::DesktopSystemProxy
        );
        // Headless and mobile NEVER select Tier 1 even if `tier1_eligible` were true.
        assert_eq!(
            detect_preferred_tier_with_netext(true, false, true, true),
            RuntimeTier::HeadlessFake
        );
        assert_eq!(
            detect_preferred_tier_with_netext(false, true, false, true),
            RuntimeTier::MobileVpn
        );
        // Non-macOS targets NEVER select macOS Tier 1 even if `tier1_eligible` is passed as true.
        let expected_when_eligible = if cfg!(target_os = "macos") {
            RuntimeTier::MacOsNetExt
        } else {
            RuntimeTier::DesktopSystemProxy
        };
        assert_eq!(
            detect_preferred_tier_with_netext(true, false, false, true),
            expected_when_eligible
        );

        // In unsigned dev / test runs (`!is_tier1_eligible()`), `create_backend` produces a
        // functional Tier 3 desktop proxy backend that accepts `apply_config` cleanly.
        if !macos_netext::is_tier1_eligible() {
            let mut backend = create_backend(true, false, false);
            assert_eq!(backend.tier(), RuntimeTier::DesktopSystemProxy);
            let cfg = ServiceConfig {
                protection_enabled: true,
                ..ServiceConfig::default()
            };
            let st = backend
                .apply_config(&cfg)
                .expect("Tier 3 desktop backend must accept config cleanly");
            assert!(
                !st.running,
                "configuration alone does not claim the system proxy"
            );
        }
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

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn mobile_and_headless_backends_support_local_dns_toggle() {
        use adshield_dns::{DnsResolver, NetworkUpstream, ResolverConfig, UPSTREAM_PRESETS};
        use adshield_filter::FilterEngine;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(async {
            let resolver = Arc::new(DnsResolver::new(
                Arc::new(FilterEngine::empty()),
                Arc::new(NetworkUpstream::new(UPSTREAM_PRESETS[0].to_protocol())),
                ResolverConfig::default(),
            ));
            let mut backend = create_backend(false, true, false);
            assert_eq!(backend.tier(), RuntimeTier::MobileVpn);

            let start = |backend: &mut dyn ControlPlaneBackend| {
                let LocalDnsToggleAction::Starting(fut) =
                    backend.prepare_local_dns_toggle(Arc::clone(&resolver))
                else {
                    panic!("expected an available DNS listener slot");
                };
                fut
            };
            let abandoned = start(backend.as_mut());
            assert!(matches!(
                backend.prepare_local_dns_toggle(Arc::clone(&resolver)),
                LocalDnsToggleAction::Busy
            ));
            drop(abandoned);
            let stale = start(backend.as_mut());
            backend.stop().expect("invalidate pending start");
            let replacement = start(backend.as_mut());
            assert!(stale.await.is_err(), "a stopped listener must stay stopped");
            assert!(backend.status().local_dns_addr.is_none());
            assert!(matches!(
                backend.prepare_local_dns_toggle(Arc::clone(&resolver)),
                LocalDnsToggleAction::Busy
            ));
            let addr = replacement.await.expect("start local dns");
            assert!(addr.starts_with("127.0.0.1:"));
            assert_eq!(backend.status().local_dns_addr, Some(addr));

            match backend.prepare_local_dns_toggle(resolver) {
                LocalDnsToggleAction::Stopped(fut) => {
                    fut.await;
                    assert!(backend.status().local_dns_addr.is_none());
                }
                _ => panic!("expected LocalDnsToggleAction::Stopped for active mobile backend"),
            }
        });
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn local_dns_prefers_requested_port_and_falls_back_to_ephemeral_when_busy() {
        use adshield_dns::{DnsResolver, NetworkUpstream, ResolverConfig, UPSTREAM_PRESETS};
        use adshield_filter::FilterEngine;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(async {
            let resolver = Arc::new(DnsResolver::new(
                Arc::new(FilterEngine::empty()),
                Arc::new(NetworkUpstream::new(UPSTREAM_PRESETS[0].to_protocol())),
                ResolverConfig::default(),
            ));

            // Occupy a loopback UDP port so `start_local_dns_with_preferred_port` must fall back to `:0`.
            let blocker = tokio::net::UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
                .await
                .expect("bind blocker UDP socket");
            let busy_port = blocker.local_addr().expect("blocker addr").port();

            let fallback_srv =
                start_local_dns_with_preferred_port(busy_port, Arc::clone(&resolver))
                    .await
                    .expect("fallback bind must succeed when preferred port is busy");
            assert_eq!(
                fallback_srv.local_addr().ip(),
                std::net::Ipv4Addr::LOCALHOST
            );
            assert_ne!(fallback_srv.local_addr().port(), 0);
            assert_ne!(fallback_srv.local_addr().port(), busy_port);
            fallback_srv.stop().await;

            // Free the port and verify the exact preferred port is bound when available.
            drop(blocker);
            let preferred_srv = start_local_dns_with_preferred_port(busy_port, resolver)
                .await
                .expect("preferred port bind must succeed once free");
            assert_eq!(
                preferred_srv.local_addr(),
                SocketAddr::from(([127, 0, 0, 1], busy_port))
            );
            preferred_srv.stop().await;
        });
    }
}
