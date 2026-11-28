//! Platform-agnostic control-plane backend abstraction bridging the NSH UI controller
//! to macOS Tier 1 (`NETransparentProxyProvider`), desktop Tier 3 (zero-privilege system proxy),
//! mobile VPN bridges, and headless `nsh test` fakes.

pub mod desktop_proxy;
pub mod desktop_tun;
pub mod headless_fake;
pub mod macos_netext;

#[cfg(not(target_arch = "wasm32"))]
use std::{
    cell::{OnceCell, RefCell},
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

/// Deferred async work produced by toggling the standalone in-process local UDP DNS server.
#[cfg(not(target_arch = "wasm32"))]
pub enum LocalDnsToggleAction {
    Unsupported,
    Busy,
    Stopped(Pin<Box<dyn Future<Output = ()>>>),
    Starting(Pin<Box<dyn Future<Output = Result<String, String>>>>),
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
struct LocalDnsSlotInner {
    server: Option<adshield_dns::LocalDnsServer>,
    starting: bool,
    addr: Option<String>,
}

/// Shared lazy slot owning the optional in-process [`adshield_dns::LocalDnsServer`] across
/// desktop, headless test, and Tier 1 backends without duplicating toggle/stop logic.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
pub(crate) struct LocalDnsSlot {
    inner: OnceCell<Rc<RefCell<LocalDnsSlotInner>>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl std::fmt::Debug for LocalDnsSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalDnsSlot")
            .field("addr", &self.addr())
            .finish_non_exhaustive()
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl LocalDnsSlot {
    pub(crate) const fn new() -> Self {
        Self {
            inner: OnceCell::new(),
        }
    }

    fn cell(&self) -> &Rc<RefCell<LocalDnsSlotInner>> {
        self.inner
            .get_or_init(|| Rc::new(RefCell::new(LocalDnsSlotInner::default())))
    }

    pub(crate) fn addr(&self) -> Option<String> {
        self.inner.get().and_then(|c| c.borrow().addr.clone())
    }

    pub(crate) fn stop(&self) {
        if let Some(cell) = self.inner.get() {
            let mut inner = cell.borrow_mut();
            let _ = inner.server.take();
            inner.starting = false;
            inner.addr = None;
        }
    }

    pub(crate) fn prepare_toggle(
        &self,
        resolver: Arc<adshield_dns::DnsResolver>,
    ) -> LocalDnsToggleAction {
        let cell = self.cell();
        let mut inner = cell.borrow_mut();
        if let Some(srv) = inner.server.take() {
            inner.addr = None;
            return LocalDnsToggleAction::Stopped(Box::pin(async move {
                srv.stop().await;
            }));
        }
        if inner.starting {
            return LocalDnsToggleAction::Busy;
        }
        inner.starting = true;
        let state_handle = Rc::clone(cell);
        LocalDnsToggleAction::Starting(Box::pin(async move {
            let result = adshield_dns::LocalDnsServer::start(
                SocketAddr::from(([127, 0, 0, 1], 0)),
                resolver,
            )
            .await;
            let mut inner = state_handle.borrow_mut();
            inner.starting = false;
            match result {
                Ok(server) => {
                    let addr = server.local_addr().to_string();
                    inner.server = Some(server);
                    inner.addr = Some(addr.clone());
                    Ok(addr)
                }
                Err(err) => {
                    tracing::error!(error = %err, "Failed to start local UDP DNS proxy");
                    Err(err.to_string())
                }
            }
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
    fn set_http_rules(
        &mut self,
        _rules: Arc<adshield_proxy::HttpRuleIndex>,
        _cfg: &ServiceConfig,
    ) {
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
pub fn create_backend(is_desktop: bool, is_mobile: bool, is_headless: bool) -> Box<dyn ControlPlaneBackend> {
    let tier = detect_preferred_tier(is_desktop, is_mobile, is_headless);
    match tier {
        RuntimeTier::MacOsNetExt => Box::new(macos_netext::MacOsNetExtBackend::new()),
        RuntimeTier::DesktopTun => Box::new(desktop_tun::DesktopTunBackend::new()),
        RuntimeTier::DesktopSystemProxy => {
            Box::new(desktop_proxy::DesktopProxyBackend::new_with_tier(tier))
        }
        RuntimeTier::HeadlessFake if is_desktop => {
            Box::new(desktop_proxy::DesktopProxyBackend::new_with_tier(tier))
        }
        RuntimeTier::MobileVpn | RuntimeTier::HeadlessFake => {
            Box::new(headless_fake::HeadlessControlPlaneFake::for_tier(tier))
        }
    }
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

            match backend.prepare_local_dns_toggle(Arc::clone(&resolver)) {
                LocalDnsToggleAction::Starting(fut) => {
                    let addr = fut.await.expect("start local dns");
                    assert!(addr.starts_with("127.0.0.1:"));
                    assert_eq!(backend.status().local_dns_addr, Some(addr));
                }
                _ => panic!("expected LocalDnsToggleAction::Starting for mobile backend"),
            }

            match backend.prepare_local_dns_toggle(resolver) {
                LocalDnsToggleAction::Stopped(fut) => {
                    fut.await;
                    assert!(backend.status().local_dns_addr.is_none());
                }
                _ => panic!("expected LocalDnsToggleAction::Stopped for active mobile backend"),
            }
        });
    }
}
