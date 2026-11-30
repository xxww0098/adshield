//! `adshield-proxy`: Shared two-pass `Peel -> Filter -> Wrap` filtering proxy engine for
//! Tier 3 zero-privilege desktop proxy mode and Phase 4 macOS `NETransparentProxyProvider`.

pub mod antidpi;
pub mod content_transform;
pub mod doh_intercept;
pub mod filters;
pub mod ne_rules;
pub mod peel;
pub mod pipeline;
pub mod rules_index;
pub mod scriptlets;

use std::{net::SocketAddr, sync::Arc};

use adshield_dns::DnsResolver;
use adshield_proto::{FilteringEvent, OutboundProxyConfig, ServiceConfig, UpstreamProxy};
use adshield_tls::TlsMitmEngine;
use parking_lot::RwLock;
use thiserror::Error;
use tokio::{
    net::TcpListener,
    sync::{Semaphore, broadcast, watch},
    task::JoinHandle,
};

pub use crate::{
    antidpi::{AntiDpiWriter, obfuscate_plain_http_first_packet, split_tls_client_hello_record},
    content_transform::{
        ContentEncodingKind, HtmlTransformPlan, apply_hls_rules, apply_jsonprune_rules,
        apply_replace_rules, apply_xmlprune_rules, compress_body, decompress_body_bounded,
        extract_csp_nonce, rewrite_html_streaming,
    },
    doh_intercept::{
        DohInterceptResponse, InterceptedDohQuery, extract_doh_wire_query, is_doh_http_request,
        resolve_intercepted_doh,
    },
    filters::{
        FilterPipeline, HarRecorder, ImmediateHttpResponse, LocalApiTokenStore, LocalParentalStore,
        LocalSafebrowsingStore, RequestFilterAction, RequestFilterState, ResponseBodyPlan,
        ResponseFilterResult, VIRTUAL_LOCAL_API_HOST, stealth_bits,
    },
    ne_rules::{
        ComputedNeRuleSet, HostNetworkContext, NeNetworkRuleSpec, NeRuleProtocol, compute_ne_rules,
        subtract_cidrs,
    },
    peel::{
        InboundProxyKind, OutboundDialPolicy, OutboundDialer, PeeledConnection, PrefixedStream,
        parse_authority_host_port, peel_inbound_stream,
    },
    pipeline::{PipelineContext, serve_client_stream},
    rules_index::{
        CosmeticPlan, HttpEvalContext, HttpEvalOutcome, HttpRuleIndex, RedirectResource,
        adblock_pattern_matches, resolve_redirect_resource,
    },
    scriptlets::{
        ScriptletCall, escape_js_string, parse_scriptlet_invocation, render_extended_css_script,
        render_scriptlet_js, render_stealth_dom_shims,
    },
};

/// Maximum concurrent client connections accepted by [`DesktopProxyServer`].
pub const DEFAULT_MAX_DESKTOP_PROXY_CONNECTIONS: usize = 512;

/// Errors raised by `adshield-proxy` stages.
#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("timeout: {0}")]
    Timeout(&'static str),
    #[error("SSRF protection blocked target: {0}")]
    SsrfBlocked(String),
    #[error("blocked by filtering policy: {0}")]
    Blocked(String),
    #[error("upstream error: {0}")]
    Upstream(String),
    #[error("content transform error: {0}")]
    ContentTransform(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Live Tier 3 mixed HTTP/1.1 Keep-Alive + HTTP/2 + HTTPS `CONNECT` + SOCKS5 desktop proxy server.
///
/// Upholds Ch 17.3 by binding strictly to loopback (`127.0.0.1` / `::1`) and rejecting direct
/// loopback/private SSRF dials unless explicitly enabled in `ServiceConfig::network`.
#[derive(Debug)]
pub struct DesktopProxyServer {
    local_addr: SocketAddr,
    ctx: Arc<PipelineContext>,
    chained_upstream: Arc<RwLock<Option<UpstreamProxy>>>,
    allow_loopback_for_tests: bool,
    shutdown_tx: watch::Sender<bool>,
    handle: Option<JoinHandle<()>>,
}

impl DesktopProxyServer {
    /// Starts a [`DesktopProxyServer`] bound to `bind_addr` (recommended `127.0.0.1:<port>`).
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::Io`] if binding the TCP listener fails.
    pub async fn start(
        bind_addr: SocketAddr,
        resolver: Arc<DnsResolver>,
        tls: Arc<TlsMitmEngine>,
        config: ServiceConfig,
        rules: Arc<HttpRuleIndex>,
        upstream_proxy: Option<UpstreamProxy>,
    ) -> Result<Self, ProxyError> {
        Self::start_with_options(
            bind_addr,
            resolver,
            tls,
            config,
            rules,
            upstream_proxy,
            false,
        )
        .await
    }

    /// Starts a [`DesktopProxyServer`] with explicit control over loopback upstream dialing
    /// (set `allow_loopback_targets = true` only in offline loopback integration tests).
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::Io`] if binding fails.
    pub async fn start_with_options(
        bind_addr: SocketAddr,
        resolver: Arc<DnsResolver>,
        tls: Arc<TlsMitmEngine>,
        config: ServiceConfig,
        rules: Arc<HttpRuleIndex>,
        upstream_proxy: Option<UpstreamProxy>,
        allow_loopback_targets: bool,
    ) -> Result<Self, ProxyError> {
        let (server, ready) = Self::bind(
            bind_addr,
            resolver,
            tls,
            config,
            rules,
            upstream_proxy,
            allow_loopback_targets,
        )
        .await?;
        let _ = ready.send(());
        Ok(server)
    }

    /// Binds the listener and holds queued connections until the caller has configured routing.
    /// Dropping the sender closes the listener without forwarding any traffic.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::Io`] when the listener cannot be bound.
    pub async fn bind(
        bind_addr: SocketAddr,
        resolver: Arc<DnsResolver>,
        tls: Arc<TlsMitmEngine>,
        config: ServiceConfig,
        rules: Arc<HttpRuleIndex>,
        upstream_proxy: Option<UpstreamProxy>,
        allow_loopback_targets: bool,
    ) -> Result<(Self, tokio::sync::oneshot::Sender<()>), ProxyError> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;

        let sanitized_upstream =
            upstream_proxy.filter(|up| !up.matches_local_port(local_addr.port()));
        let chained_upstream = Arc::new(RwLock::new(sanitized_upstream));

        let filters = Arc::new(FilterPipeline::new(config, rules));
        let ctx = Arc::new(PipelineContext::new(resolver, tls, filters));

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let concurrency = Arc::new(Semaphore::new(DEFAULT_MAX_DESKTOP_PROXY_CONNECTIONS));

        let loop_ctx = Arc::clone(&ctx);
        let loop_up = Arc::clone(&chained_upstream);
        let (ready, ready_rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            tokio::select! {
                result = ready_rx => if result.is_err() { return },
                _ = shutdown_rx.changed() => return,
            }
            loop {
                let permit = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    acquired = Arc::clone(&concurrency).acquire_owned() => {
                        match acquired {
                            Ok(p) => p,
                            Err(_) => break,
                        }
                    }
                };

                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let conn_ctx = Arc::clone(&loop_ctx);
                        let dialer = build_dialer_for_conn(
                            &conn_ctx.filters.config(),
                            loop_up.read().clone(),
                            Arc::clone(&conn_ctx.resolver),
                            local_addr.port(),
                            allow_loopback_targets,
                        );
                        tokio::spawn(async move {
                            let _permit = permit;
                            serve_client_stream(stream, conn_ctx, dialer, None, None).await;
                        });
                    }
                }
            }
        });

        tracing::debug!(
            port = local_addr.port(),
            has_upstream = chained_upstream.read().is_some(),
            "DesktopProxyServer (Peel->Filter->Wrap) started"
        );

        Ok((
            Self {
                local_addr,
                ctx,
                chained_upstream,
                allow_loopback_for_tests: allow_loopback_targets,
                shutdown_tx,
                handle: Some(handle),
            },
            ready,
        ))
    }

    /// Returns the actual bound listening socket address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns a thread-safe closure to update the chained upstream proxy atomically before OS proxy switch.
    pub fn upstream_setter(&self) -> Box<dyn FnOnce(Option<UpstreamProxy>) + Send> {
        let slot = Arc::clone(&self.chained_upstream);
        let port = self.local_addr.port();
        Box::new(move |up| {
            *slot.write() = up.filter(|u| !u.matches_local_port(port));
        })
    }

    /// Dynamically updates the chained upstream proxy (ignoring self-loop ports).
    pub fn set_upstream_proxy(&self, upstream_proxy: Option<UpstreamProxy>) {
        let port = self.local_addr.port();
        *self.chained_upstream.write() = upstream_proxy.filter(|u| !u.matches_local_port(port));
    }

    /// Hot-updates the runtime [`ServiceConfig`] without restarting or dropping connections.
    pub fn set_config(&self, cfg: ServiceConfig) {
        self.ctx.filters.set_config(cfg);
    }

    /// Atomically swaps the compiled [`HttpRuleIndex`] without dropping active connections.
    pub fn set_rules(&self, rules: Arc<HttpRuleIndex>) {
        self.ctx.filters.set_rules(rules);
    }

    /// Returns the shared [`TlsMitmEngine`].
    #[must_use]
    pub fn tls_engine(&self) -> Arc<TlsMitmEngine> {
        Arc::clone(&self.ctx.tls)
    }

    /// Returns the shared 10-stage [`FilterPipeline`].
    #[must_use]
    pub fn filter_pipeline(&self) -> Arc<FilterPipeline> {
        Arc::clone(&self.ctx.filters)
    }

    /// Subscribes to live [`FilteringEvent`] telemetry streamed from the proxy pipeline.
    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<FilteringEvent> {
        self.ctx.events_tx.subscribe()
    }

    /// Returns whether loopback dialing is enabled (test helper visibility).
    #[must_use]
    pub const fn allows_loopback_targets(&self) -> bool {
        self.allow_loopback_for_tests
    }

    /// Gracefully stops accepting new connections and awaits listener loop exit.
    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.handle.take() {
            let _ = handle.await;
        }
        tracing::debug!(port = self.local_addr.port(), "DesktopProxyServer stopped");
    }
}

impl Drop for DesktopProxyServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

fn build_dialer_for_conn(
    cfg: &ServiceConfig,
    chained: Option<UpstreamProxy>,
    resolver: Arc<DnsResolver>,
    self_port: u16,
    allow_loopback_for_tests: bool,
) -> OutboundDialer {
    let explicit_outbound = cfg.network.outbound_proxy.clone().filter(|p| p.enabled);

    let outbound_proxy = explicit_outbound.or_else(|| chained.map(OutboundProxyConfig::from));

    OutboundDialer::new(OutboundDialPolicy {
        outbound_proxy,
        keepalive: cfg.network.tcp_keepalive,
        allow_private_targets: cfg.network.filter_local_networks || allow_loopback_for_tests,
        allow_loopback_targets: cfg.network.filter_loopback_connections || allow_loopback_for_tests,
        self_listen_port: Some(self_port),
    })
    .with_resolver(resolver)
}
