//! Tier 3 zero-privilege desktop control-plane backend (System Proxy + Local UDP/TCP DNS).

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
use std::net::SocketAddr;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;
use std::{cell::RefCell, rc::Rc};

#[cfg(not(target_arch = "wasm32"))]
use adshield_dns::DnsResolver;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
use adshield_proto::DEFAULT_SYSTEM_PROXY_PORT;
use adshield_proto::{ControlError, RuntimeStatus, RuntimeTier, ServiceConfig, SnapshotDescriptor};
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
use adshield_proxy::{DesktopProxyServer, HttpRuleIndex};
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
use adshield_tls::TlsMitmEngine;

use crate::control_plane::ControlPlaneBackend;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
use crate::control_plane::ProxySyncFuture;
#[cfg(not(target_arch = "wasm32"))]
use crate::control_plane::{LocalDnsSlot, LocalDnsToggleAction};

struct DesktopProxyInner {
    status: RuntimeStatus,
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    http_proxy_server: Option<DesktopProxyServer>,
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    root_ca_der: Option<Vec<u8>>,
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    system_proxy_seq: u64,
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    proxy_sync_lock: Rc<tokio::sync::Mutex<()>>,
}

impl std::fmt::Debug for DesktopProxyInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DesktopProxyInner")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// Owns the live Tier 3 desktop proxy server, standalone local UDP DNS server, and OS system proxy lifecycle.
#[derive(Debug)]
pub struct DesktopProxyBackend {
    inner: Rc<RefCell<DesktopProxyInner>>,
    #[cfg(not(target_arch = "wasm32"))]
    local_dns: LocalDnsSlot,
}

impl Default for DesktopProxyBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl DesktopProxyBackend {
    /// Creates an idle Tier 3 desktop proxy backend.
    #[must_use]
    pub fn new() -> Self {
        Self::new_with_tier(RuntimeTier::DesktopSystemProxy)
    }

    /// Creates an idle desktop proxy backend reporting `tier` (e.g. `DesktopSystemProxy` or `HeadlessFake`).
    #[must_use]
    pub fn new_with_tier(tier: RuntimeTier) -> Self {
        Self {
            inner: Rc::new(RefCell::new(DesktopProxyInner {
                status: RuntimeStatus::idle(tier),
                #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
                http_proxy_server: None,
                #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
                root_ca_der: None,
                #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
                system_proxy_seq: 0,
                #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
                proxy_sync_lock: Rc::default(),
            })),
            #[cfg(not(target_arch = "wasm32"))]
            local_dns: LocalDnsSlot::new(),
        }
    }
}

impl ControlPlaneBackend for DesktopProxyBackend {
    fn tier(&self) -> RuntimeTier {
        self.inner.borrow().status.tier
    }

    fn status(&self) -> RuntimeStatus {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let mut st = self.inner.borrow().status.clone();
            st.local_dns_addr = self.local_dns.addr();
            st
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.inner.borrow().status.clone()
        }
    }

    fn apply_config(&mut self, cfg: &ServiceConfig) -> Result<RuntimeStatus, ControlError> {
        let mut inner = self.inner.borrow_mut();
        inner.status.running &= cfg.protection_enabled;
        inner.status.https_mitm_active = cfg.protection_enabled && cfg.https.enabled;
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        if let Some(proxy) = inner.http_proxy_server.as_ref() {
            proxy.set_config(cfg.clone());
            let effective_ca = if cfg.https.enabled {
                inner
                    .root_ca_der
                    .clone()
                    .or_else(|| proxy.tls_engine().root_ca_cert_der())
            } else {
                None
            };
            proxy.filter_pipeline().set_root_ca_der(effective_ca);
        }
        Ok(inner.status.clone())
    }

    fn reload_snapshot(&mut self, snapshot: &SnapshotDescriptor) -> Result<(), ControlError> {
        let mut inner = self.inner.borrow_mut();
        inner.status.active_snapshot_generation = snapshot.generation;
        inner.status.active_rule_count = usize::try_from(snapshot.rule_count).unwrap_or(usize::MAX);
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ControlError> {
        let mut inner = self.inner.borrow_mut();
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        {
            inner.system_proxy_seq = inner.system_proxy_seq.wrapping_add(1);
            if let Err(err) = crate::system_proxy::restore_system_proxy() {
                tracing::warn!(error = %err, "Failed to restore OS system proxy on stop");
                inner.status.last_error = Some(err.clone());
                return Err(ControlError::OperationFailed(err));
            }
            inner.http_proxy_server.take();
        }
        #[cfg(not(target_arch = "wasm32"))]
        self.local_dns.stop();
        inner.status.running = false;
        inner.status.https_mitm_active = false;
        inner.status.local_proxy_addr = None;
        inner.status.local_dns_addr = None;
        inner.status.chained_upstream_proxy = None;
        inner.status.last_error = None;
        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn install_exit_hooks(&self) {
        crate::system_proxy::install_exit_restore_handler();
    }

    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    fn set_http_rules(&mut self, rules: Arc<HttpRuleIndex>, cfg: &ServiceConfig) {
        let inner = self.inner.borrow();
        if let Some(srv) = inner.http_proxy_server.as_ref() {
            srv.set_rules(rules);
            srv.set_config(cfg.clone());
        }
    }

    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    fn set_root_ca_der(&mut self, root_ca_der: Option<Vec<u8>>) {
        let mut inner = self.inner.borrow_mut();
        inner.root_ca_der = root_ca_der.clone();
        if let Some(srv) = inner.http_proxy_server.as_ref() {
            srv.filter_pipeline().set_root_ca_der(root_ca_der);
        }
    }

    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    fn observe_proxy_ownership(&self) -> Option<crate::control_plane::ProxyOwnershipFuture> {
        let inner = self.inner.borrow();
        let port = inner.http_proxy_server.as_ref()?.local_addr().port();
        let seq = inner.system_proxy_seq;
        let lock = Rc::clone(&inner.proxy_sync_lock);
        let state = Rc::clone(&self.inner);
        Some(Box::pin(async move {
            let _sync = lock.lock().await;
            if state.borrow().system_proxy_seq != seq {
                return None;
            }
            let obs = if crate::system_proxy::is_headless_fake() {
                crate::system_proxy::observe_system_proxy(port)
            } else {
                tokio::task::spawn_blocking(move || crate::system_proxy::observe_system_proxy(port))
                    .await
                    .unwrap_or(crate::system_proxy::ProxyObservation {
                        owned: false,
                        chained_upstream: None,
                    })
            };
            let mut inner = state.borrow_mut();
            if inner.system_proxy_seq != seq {
                return None;
            }
            if let Some(srv) = inner.http_proxy_server.as_ref() {
                srv.set_upstream_proxy(obs.chained_upstream.clone());
            }
            inner.status.running = obs.owned;
            inner.status.chained_upstream_proxy = obs
                .chained_upstream
                .as_ref()
                .map(adshield_proto::UpstreamProxy::display_addr);
            Some(inner.status.clone())
        }))
    }

    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    fn prepare_proxy_sync(
        &mut self,
        enable: bool,
        resolver: Arc<DnsResolver>,
        tls_engine: Arc<TlsMitmEngine>,
        cfg: ServiceConfig,
        http_rules: Arc<HttpRuleIndex>,
    ) -> Option<ProxySyncFuture> {
        let mut inner = self.inner.borrow_mut();
        let seq = inner.system_proxy_seq.wrapping_add(1);
        inner.system_proxy_seq = seq;
        let sync_lock = Rc::clone(&inner.proxy_sync_lock);
        let state_handle = Rc::clone(&self.inner);

        if !enable {
            return Some(Box::pin(async move {
                let _sync = sync_lock.lock().await;
                if state_handle.borrow().system_proxy_seq != seq {
                    return None;
                }
                let restore_res = if crate::system_proxy::is_headless_fake() {
                    crate::system_proxy::restore_system_proxy()
                } else {
                    tokio::task::spawn_blocking(crate::system_proxy::restore_system_proxy)
                        .await
                        .unwrap_or_else(|_| Err("system proxy worker aborted".to_owned()))
                };
                let (server, result) = {
                    let mut inner = state_handle.borrow_mut();
                    if inner.system_proxy_seq != seq {
                        return None;
                    }
                    match restore_res {
                        Ok(()) => {
                            let server = inner.http_proxy_server.take();
                            inner.status.running = false;
                            inner.status.https_mitm_active = false;
                            inner.status.local_proxy_addr = None;
                            inner.status.chained_upstream_proxy = None;
                            inner.status.last_error = None;
                            (server, Some(Ok(inner.status.clone())))
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "Failed to restore desktop OS system proxy");
                            let addr_str = inner
                                .http_proxy_server
                                .as_ref()
                                .map(|s| s.local_addr().to_string())
                                .or_else(|| inner.status.local_proxy_addr.clone())
                                .unwrap_or_else(|| "127.0.0.1".to_owned());
                            inner.status.last_error = Some(err.clone());
                            (None, Some(Err((addr_str, err))))
                        }
                    }
                };
                if let Some(srv) = server {
                    srv.stop().await;
                }
                result
            }));
        }

        let cached_ca_der = if cfg.https.enabled {
            inner
                .root_ca_der
                .clone()
                .or_else(|| tls_engine.root_ca_cert_der())
        } else {
            None
        };
        Some(Box::pin(async move {
            let _sync = sync_lock.lock().await;
            if state_handle.borrow().system_proxy_seq != seq {
                return None;
            }
            let existing_info = state_handle
                .borrow()
                .http_proxy_server
                .as_ref()
                .map(|existing| {
                    existing.set_config(cfg.clone());
                    existing.set_rules(Arc::clone(&http_rules));
                    existing
                        .filter_pipeline()
                        .set_root_ca_der(cached_ca_der.clone());
                    let addr = existing.local_addr();
                    (addr.port(), addr.to_string())
                });
            let (port, addr_str, newly_started) = if let Some((port, addr_str)) = existing_info {
                (port, addr_str, None)
            } else {
                let start_res = if crate::system_proxy::is_headless_fake() {
                    DesktopProxyServer::bind(
                        SocketAddr::from(([127, 0, 0, 1], 0)),
                        Arc::clone(&resolver),
                        Arc::clone(&tls_engine),
                        cfg,
                        http_rules,
                        None,
                        false,
                    )
                    .await
                } else {
                    match DesktopProxyServer::bind(
                        SocketAddr::from(([127, 0, 0, 1], DEFAULT_SYSTEM_PROXY_PORT)),
                        Arc::clone(&resolver),
                        Arc::clone(&tls_engine),
                        cfg.clone(),
                        Arc::clone(&http_rules),
                        None,
                        false,
                    )
                    .await
                    {
                        Ok(srv) => Ok(srv),
                        Err(_) => {
                            DesktopProxyServer::bind(
                                SocketAddr::from(([127, 0, 0, 1], 0)),
                                Arc::clone(&resolver),
                                Arc::clone(&tls_engine),
                                cfg,
                                http_rules,
                                None,
                                false,
                            )
                            .await
                        }
                    }
                };

                match start_res {
                    Ok((srv, ready)) => {
                        let a = srv.local_addr();
                        (a.port(), a.to_string(), Some((srv, ready)))
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "Failed to bind desktop HTTP/SOCKS filter proxy");
                        let mut inner = state_handle.borrow_mut();
                        if inner.system_proxy_seq == seq {
                            inner.status.running = false;
                            inner.status.last_error = Some(err.to_string());
                            return Some(Err(("127.0.0.1".to_owned(), err.to_string())));
                        }
                        return None;
                    }
                }
            };

            if state_handle.borrow().system_proxy_seq != seq {
                if let Some((srv, _)) = newly_started {
                    srv.stop().await;
                }
                return None;
            }

            let ready = newly_started.map(|(srv, ready)| {
                let mut inner = state_handle.borrow_mut();
                let effective_ca = if srv.tls_engine().is_mitm_ready() {
                    inner.root_ca_der.clone().or(cached_ca_der)
                } else {
                    inner.root_ca_der.clone()
                };
                srv.filter_pipeline().set_root_ca_der(effective_ca);
                inner.http_proxy_server = Some(srv);
                ready
            });

            let setter = state_handle
                .borrow()
                .http_proxy_server
                .as_ref()
                .map(DesktopProxyServer::upstream_setter);

            let activation_res = if crate::system_proxy::is_headless_fake() {
                crate::system_proxy::enable_system_proxy(port, |up| {
                    if let Some(set_up) = setter {
                        set_up(up);
                    }
                })
            } else {
                tokio::task::spawn_blocking(move || {
                    crate::system_proxy::enable_system_proxy(port, |up| {
                        if let Some(set_up) = setter {
                            set_up(up);
                        }
                    })
                })
                .await
                .unwrap_or_else(|_| Err("system proxy worker aborted".to_owned()))
            };

            if state_handle.borrow().system_proxy_seq != seq {
                if activation_res.is_ok_and(|activation| activation.os_configured) {
                    let rollback_res = if crate::system_proxy::is_headless_fake() {
                        crate::system_proxy::restore_system_proxy()
                    } else {
                        tokio::task::spawn_blocking(crate::system_proxy::restore_system_proxy)
                            .await
                            .unwrap_or_else(|_| Err("system proxy worker aborted".to_owned()))
                    };
                    if let Err(err) = rollback_res {
                        tracing::warn!(error = %err, "Failed to roll back superseded system proxy takeover");
                        if let Some(ready) = ready {
                            let _ = ready.send(());
                        }
                        return None;
                    }
                }
                if ready.is_some() {
                    let server = state_handle.borrow_mut().http_proxy_server.take();
                    if let Some(srv) = server {
                        srv.stop().await;
                    }
                }
                return None;
            }

            let mut inner = state_handle.borrow_mut();
            match activation_res {
                Ok(activation) => {
                    if let Some(ready) = ready {
                        let _ = ready.send(());
                    }
                    tracing::debug!(
                        os_configured = activation.os_configured,
                        has_chained_upstream = activation.chained_upstream.is_some(),
                        "Desktop system proxy synchronized"
                    );
                    inner.status.running = activation.os_configured;
                    inner.status.local_proxy_addr = Some(addr_str);
                    inner.status.chained_upstream_proxy = activation
                        .chained_upstream
                        .as_ref()
                        .map(adshield_proto::UpstreamProxy::display_addr);
                    inner.status.last_error = None;
                    Some(Ok(inner.status.clone()))
                }
                Err(err) => {
                    tracing::warn!(error = %err, "Failed to activate desktop OS system proxy");
                    inner.status.running = false;
                    inner.http_proxy_server.take();
                    inner.status.local_proxy_addr = None;
                    inner.status.chained_upstream_proxy = None;
                    inner.status.last_error = Some(err.clone());
                    Some(Err((addr_str, err)))
                }
            }
        }))
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn prepare_local_dns_toggle(&mut self, resolver: Arc<DnsResolver>) -> LocalDnsToggleAction {
        self.local_dns.prepare_toggle(resolver)
    }
}

#[cfg(all(
    test,
    any(target_os = "macos", target_os = "windows", target_os = "linux")
))]
mod tests {
    use super::*;
    use adshield_dns::{NetworkUpstream, ResolverConfig, UPSTREAM_PRESETS};
    use adshield_filter::FilterEngine;
    use adshield_tls::RootCaMaterial;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn fetch_cert_cer(proxy_addr: SocketAddr) -> Vec<u8> {
        let mut stream = tokio::net::TcpStream::connect(proxy_addr)
            .await
            .expect("connect to local desktop proxy");
        stream
            .write_all(
                b"GET http://local.adshield.internal/cert.cer HTTP/1.1\r\nHost: local.adshield.internal\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("write GET /cert.cer");
        let mut resp = Vec::new();
        stream
            .read_to_end(&mut resp)
            .await
            .expect("read /cert.cer response");
        resp
    }

    #[test]
    fn desktop_proxy_backend_syncs_root_ca_der_live_to_active_proxy() {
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
            let tls = Arc::new(TlsMitmEngine::new());
            let mut cfg = ServiceConfig {
                protection_enabled: true,
                ..ServiceConfig::default()
            };
            let rules = Arc::new(HttpRuleIndex::empty());

            // Start proxy in Layer 1 (zero-CA mode): `/cert.cer` must return 404.
            let srv = DesktopProxyServer::start(
                SocketAddr::from(([127, 0, 0, 1], 0)),
                resolver,
                Arc::clone(&tls),
                cfg.clone(),
                rules,
                None,
            )
            .await
            .expect("start desktop proxy server");
            let addr = srv.local_addr();

            let mut backend = DesktopProxyBackend::new();
            backend.inner.borrow_mut().http_proxy_server = Some(srv);

            let resp_before = fetch_cert_cer(addr).await;
            assert!(
                String::from_utf8_lossy(&resp_before).starts_with("HTTP/1.1 404"),
                "expected 404 before Layer 2 activation"
            );

            // Activate Layer 2 at runtime: install the minted intermediate CA on `TlsMitmEngine`
            // and push Root CA DER into the live proxy backend (mirroring `activate_https_mitm_layer2`
            // so `/cert.cer` works with both static pipeline DER and bound `TlsMitmEngine` lookups).
            let root = RootCaMaterial::generate_local_personal_ca().expect("generate CA");
            let inter = root
                .mint_intermediate_ca(std::time::Duration::from_secs(3600))
                .expect("mint intermediate CA");
            let der = root.cert_der().to_vec();
            tls.install_intermediate_ca(inter);
            backend.set_root_ca_der(Some(der.clone()));
            cfg.https.enabled = true;
            let _ = backend.apply_config(&cfg).expect("apply config");

            let resp_after = fetch_cert_cer(addr).await;
            let sep = resp_after
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("HTTP response header separator");
            let head = String::from_utf8_lossy(&resp_after[..sep]);
            assert!(
                head.starts_with("HTTP/1.1 200"),
                "unexpected status: {head}"
            );
            assert_eq!(&resp_after[sep + 4..], der.as_slice());

            // Disabling Layer 2 clears both the intermediate CA and proxy DER immediately back to 404.
            tls.clear_intermediate_ca();
            backend.set_root_ca_der(None);
            let resp_cleared = fetch_cert_cer(addr).await;
            assert!(
                String::from_utf8_lossy(&resp_cleared).starts_with("HTTP/1.1 404"),
                "expected 404 after clearing Root CA DER"
            );

            let srv = backend.inner.borrow_mut().http_proxy_server.take();
            if let Some(srv) = srv {
                srv.stop().await;
            }
        });
    }

    #[test]
    fn restore_failure_keeps_listener_alive_until_retry_succeeds() {
        let _guard = crate::system_proxy::TEST_FAKE_LOCK
            .lock()
            .expect("fake lock");
        let _reset = crate::system_proxy::FakeProxyReset::new();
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
            let tls = Arc::new(TlsMitmEngine::new());
            let cfg = ServiceConfig {
                protection_enabled: true,
                ..ServiceConfig::default()
            };
            let rules = Arc::new(HttpRuleIndex::empty());
            let mut backend = DesktopProxyBackend::new();

            let started = backend
                .prepare_proxy_sync(
                    true,
                    Arc::clone(&resolver),
                    Arc::clone(&tls),
                    cfg.clone(),
                    Arc::clone(&rules),
                )
                .expect("start future")
                .await
                .expect("start outcome")
                .expect("start ok");
            let addr_str = started.local_proxy_addr.expect("local proxy addr");
            let addr: SocketAddr = addr_str.parse().expect("socket addr");
            assert!(started.running);

            crate::system_proxy::set_fake_fail_next_restore_for_test(Some(
                "Cannot commit and apply macOS proxy settings",
            ));
            let stop_err = backend
                .stop()
                .expect_err("stop must propagate restore error");
            assert!(stop_err.to_string().contains("Cannot commit"));
            assert!(backend.status().running);
            assert_eq!(backend.status().local_proxy_addr, Some(addr_str.clone()));
            assert!(backend.status().last_error.is_some());
            assert!(tokio::net::TcpStream::connect(addr).await.is_ok());

            crate::system_proxy::set_fake_fail_next_restore_for_test(Some(
                "Cannot commit and apply macOS proxy settings",
            ));
            let (err_addr, err_msg) = backend
                .prepare_proxy_sync(
                    false,
                    Arc::clone(&resolver),
                    Arc::clone(&tls),
                    cfg.clone(),
                    Arc::clone(&rules),
                )
                .expect("pause future")
                .await
                .expect("pause outcome")
                .expect_err("pause must report restore failure");
            assert_eq!(err_addr, addr_str);
            assert!(err_msg.contains("Cannot commit"));
            assert!(backend.status().running);
            assert_eq!(backend.status().local_proxy_addr, Some(addr_str.clone()));
            assert_eq!(backend.status().last_error, Some(err_msg));
            assert!(tokio::net::TcpStream::connect(addr).await.is_ok());

            let paused = backend
                .prepare_proxy_sync(false, resolver, tls, cfg, rules)
                .expect("retry pause future")
                .await
                .expect("retry outcome")
                .expect("retry pause ok");
            assert!(!paused.running);
            assert!(paused.local_proxy_addr.is_none());
            assert!(paused.last_error.is_none());
            assert!(backend.status().local_proxy_addr.is_none());
            assert!(backend.status().last_error.is_none());
            assert!(tokio::net::TcpStream::connect(addr).await.is_err());
        });
    }

    async fn spawn_mock_connect_proxy() -> (
        u16,
        Arc<std::sync::Mutex<Vec<String>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock proxy");
        let port = listener.local_addr().expect("mock proxy addr").port();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_loop = Arc::clone(&seen);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let seen_conn = Arc::clone(&seen_loop);
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(512);
                    let mut chunk = [0u8; 256];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        let Ok(n) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.len() > 8192 {
                            return;
                        }
                    }
                    let req = String::from_utf8_lossy(&buf);
                    let first_line = req.lines().next().unwrap_or_default().to_owned();
                    seen_conn.lock().expect("seen lock").push(first_line);
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await;
                    let _ = stream.flush().await;
                    let mut drain = [0u8; 64];
                    let _ = stream.read(&mut drain).await;
                });
            }
        });
        (port, seen, handle)
    }

    async fn send_connect(proxy_addr: SocketAddr, target: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(proxy_addr)
            .await
            .expect("connect to desktop proxy");
        let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        stream
            .write_all(req.as_bytes())
            .await
            .expect("write CONNECT");
        let mut buf = [0u8; 256];
        let n = stream.read(&mut buf).await.expect("read response");
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }

    #[test]
    fn upstream_port_change_updates_live_forwarding_and_status() {
        let _guard = crate::system_proxy::TEST_FAKE_LOCK
            .lock()
            .expect("fake lock");
        let _reset = crate::system_proxy::FakeProxyReset::new();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");

        rt.block_on(async {
            let (port_a, seen_a, task_a) = spawn_mock_connect_proxy().await;
            let (port_b, seen_b, task_b) = spawn_mock_connect_proxy().await;

            crate::system_proxy::set_fake_initial_upstream_for_test(Some(
                adshield_proto::UpstreamProxy::Http {
                    host: "127.0.0.1".into(),
                    port: port_a,
                },
            ));

            let resolver = Arc::new(DnsResolver::new(
                Arc::new(FilterEngine::empty()),
                Arc::new(NetworkUpstream::new(UPSTREAM_PRESETS[0].to_protocol())),
                ResolverConfig::default(),
            ));
            let tls = Arc::new(TlsMitmEngine::new());
            let cfg = ServiceConfig {
                protection_enabled: true,
                ..ServiceConfig::default()
            };
            let rules = Arc::new(HttpRuleIndex::empty());
            let mut backend = DesktopProxyBackend::new();

            let started = backend
                .prepare_proxy_sync(
                    true,
                    Arc::clone(&resolver),
                    Arc::clone(&tls),
                    cfg.clone(),
                    Arc::clone(&rules),
                )
                .expect("start future")
                .await
                .expect("start outcome")
                .expect("start ok");
            let proxy_addr: SocketAddr = started
                .local_proxy_addr
                .as_deref()
                .expect("local proxy addr")
                .parse()
                .expect("socket addr");
            assert_eq!(
                started.chained_upstream_proxy.as_deref(),
                Some(format!("127.0.0.1:{port_a}").as_str())
            );

            let resp1 = send_connect(proxy_addr, "example.com:443").await;
            assert!(resp1.starts_with("HTTP/1.1 200"), "{resp1}");
            assert_eq!(
                seen_a.lock().expect("seen_a").as_slice(),
                ["CONNECT example.com:443 HTTP/1.1"]
            );
            assert!(seen_b.lock().expect("seen_b").is_empty());

            // VPN moves from port_a to port_b; observation must rewire live forwarding.
            crate::system_proxy::set_fake_initial_upstream_for_test(Some(
                adshield_proto::UpstreamProxy::Http {
                    host: "127.0.0.1".into(),
                    port: port_b,
                },
            ));
            let observed = backend
                .observe_proxy_ownership()
                .expect("observe future")
                .await
                .expect("observed status");
            assert!(!observed.running);
            assert_eq!(
                observed.chained_upstream_proxy.as_deref(),
                Some(format!("127.0.0.1:{port_b}").as_str())
            );

            let resp2 = send_connect(proxy_addr, "example.com:443").await;
            assert!(resp2.starts_with("HTTP/1.1 200"), "{resp2}");
            assert_eq!(seen_a.lock().expect("seen_a").len(), 1);
            assert_eq!(
                seen_b.lock().expect("seen_b").as_slice(),
                ["CONNECT example.com:443 HTTP/1.1"]
            );

            // Clearing upstream removes stale chained proxy so loopback target fails closed locally.
            crate::system_proxy::set_fake_initial_upstream_for_test(None);
            let cleared = backend
                .observe_proxy_ownership()
                .expect("observe cleared")
                .await
                .expect("cleared status");
            assert!(cleared.chained_upstream_proxy.is_none());
            let resp3 = send_connect(proxy_addr, "127.0.0.1:443").await;
            assert!(resp3.starts_with("HTTP/1.1 502"), "{resp3}");
            assert_eq!(seen_a.lock().expect("seen_a").len(), 1);
            assert_eq!(seen_b.lock().expect("seen_b").len(), 1);

            let _ = backend
                .prepare_proxy_sync(false, resolver, tls, cfg, rules)
                .expect("stop future")
                .await;
            task_a.abort();
            task_b.abort();
        });
    }
}
