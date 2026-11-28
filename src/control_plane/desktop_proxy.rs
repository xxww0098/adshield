//! Tier 3 zero-privilege desktop control-plane backend (System Proxy + Local UDP/TCP DNS).

use std::{cell::RefCell, rc::Rc};
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
use std::net::SocketAddr;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;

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
#[cfg(not(target_arch = "wasm32"))]
use crate::control_plane::{LocalDnsSlot, LocalDnsToggleAction};
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
use crate::control_plane::ProxySyncFuture;

struct DesktopProxyInner {
    status: RuntimeStatus,
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    http_proxy_server: Option<DesktopProxyServer>,
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    system_proxy_seq: u64,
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
                system_proxy_seq: 0,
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
        inner.status.running = cfg.protection_enabled;
        inner.status.https_mitm_active = cfg.protection_enabled && cfg.https.enabled;
        inner.status.last_error = None;
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        if let Some(proxy) = inner.http_proxy_server.as_ref() {
            proxy.set_config(cfg.clone());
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
            let _ = inner.http_proxy_server.take();
            crate::system_proxy::restore_system_proxy();
        }
        #[cfg(not(target_arch = "wasm32"))]
        self.local_dns.stop();
        inner.status.running = false;
        inner.status.https_mitm_active = false;
        inner.status.local_proxy_addr = None;
        inner.status.local_dns_addr = None;
        inner.status.chained_upstream_proxy = None;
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

        if !enable {
            let server = inner.http_proxy_server.take();
            inner.status.running = false;
            inner.status.https_mitm_active = false;
            inner.status.local_proxy_addr = None;
            inner.status.chained_upstream_proxy = None;
            inner.status.last_error = None;
            return Some(Box::pin(async move {
                if let Some(srv) = server {
                    srv.stop().await;
                }
                if crate::system_proxy::is_headless_fake() {
                    crate::system_proxy::restore_system_proxy();
                } else {
                    let _ =
                        tokio::task::spawn_blocking(crate::system_proxy::restore_system_proxy)
                            .await;
                }
                None
            }));
        }

        let existing_info = inner.http_proxy_server.as_ref().map(|existing| {
            existing.set_config(cfg.clone());
            existing.set_rules(Arc::clone(&http_rules));
            let addr = existing.local_addr();
            (addr.port(), addr.to_string())
        });
        let state_handle = Rc::clone(&self.inner);

        Some(Box::pin(async move {
            let (port, addr_str, newly_started) = if let Some((port, addr_str)) = existing_info {
                (port, addr_str, None)
            } else {
                let start_res = if crate::system_proxy::is_headless_fake() {
                    DesktopProxyServer::start(
                        SocketAddr::from(([127, 0, 0, 1], 0)),
                        Arc::clone(&resolver),
                        Arc::clone(&tls_engine),
                        cfg,
                        http_rules,
                        None,
                    )
                    .await
                } else {
                    match DesktopProxyServer::start(
                        SocketAddr::from(([127, 0, 0, 1], DEFAULT_SYSTEM_PROXY_PORT)),
                        Arc::clone(&resolver),
                        Arc::clone(&tls_engine),
                        cfg.clone(),
                        Arc::clone(&http_rules),
                        None,
                    )
                    .await
                    {
                        Ok(srv) => Ok(srv),
                        Err(_) => {
                            DesktopProxyServer::start(
                                SocketAddr::from(([127, 0, 0, 1], 0)),
                                Arc::clone(&resolver),
                                Arc::clone(&tls_engine),
                                cfg,
                                http_rules,
                                None,
                            )
                            .await
                        }
                    }
                };

                match start_res {
                    Ok(srv) => {
                        let a = srv.local_addr();
                        (a.port(), a.to_string(), Some(srv))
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
                if let Some(srv) = newly_started {
                    srv.stop().await;
                }
                return None;
            }

            if let Some(srv) = newly_started {
                state_handle.borrow_mut().http_proxy_server = Some(srv);
            }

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
                if activation_res.is_ok() {
                    if crate::system_proxy::is_headless_fake() {
                        crate::system_proxy::restore_system_proxy();
                    } else {
                        let _ =
                            tokio::task::spawn_blocking(crate::system_proxy::restore_system_proxy)
                                .await;
                    }
                }
                return None;
            }

            let mut inner = state_handle.borrow_mut();
            match activation_res {
                Ok(activation) => {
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
                    inner.status.local_proxy_addr = Some(addr_str.clone());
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
