//! Two-pass `Peel -> Filter -> Wrap` HTTP/1.1 Keep-Alive + HTTP/2 + HTTPS MITM stream engine.
//!
//! Architecture:
//! 1. **Client Side (`Local Peel / Wrap`)**:
//!    - `ProxyPeelStage` peels HTTP `CONNECT`, absolute-URI HTTP, SOCKS5, or transparent NE flows.
//!    - Zero-CA Layer 1 mode inspects target hostname / TLS SNI / plain HTTP Keep-Alive requests
//!      and enforces DNS + `$network` + HTTP URL/Stealth/Header/Content/HTML filtering without CA.
//!    - Opt-in Layer 2 HTTPS MITM mode uses `tokio_rustls::LazyConfigAcceptor` to pause at
//!      `ClientHello`, dials upstream (wrapped by `AntiDpiWriter`), runs two-stage async certificate
//!      verification (`Stage1CertVerifier` + `verify_peer_async`), mints the leaf cert via the
//!      ephemeral 24h Intermediate CA, and terminates HTTP/1.1 Keep-Alive & HTTP/2 via `hyper`.
//! 2. **Core Filtering (shared across HTTP/1.1, HTTP/2, and future Phase 4 HTTP/3)**:
//!    - `DohInterceptUnit` handles RFC 8484 DoH in-process via `DnsResolver`.
//!    - 10-stage `FilterPipeline` (`#0`..`#9`) including virtual HTTPS `local.adshield.internal`.
//! 3. **Upstream Side (`Remote Wrap / Peel`)**:
//!    - `OutboundDialer` (direct with keepalive + SSRF guard, or chained HTTP/HTTPS/SOCKS4/SOCKS5)
//!      wrapped by `AntiDpiWriter` + optional upstream `rustls` (with ECH from `EchConfigCache`).

use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use adshield_dns::DnsResolver;
use adshield_filter::DnsRecordType;
use adshield_proto::{
    EventAction, EventProtocol, FilteringEvent, ResourceTypeFlags, ServiceConfig,
};
use adshield_tls::{
    Stage2PolicyConfig, Stage2Verdict, TlsMitmEngine, parse_client_hello_preview,
    verify_peer_async,
};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto as hyper_auto,
};
use rustls::pki_types::ServerName;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, copy_bidirectional},
    sync::{Mutex as AsyncMutex, broadcast},
};
use tokio_rustls::TlsConnector;

use crate::{
    ProxyError,
    antidpi::AntiDpiWriter,
    doh_intercept::{extract_doh_wire_query, is_doh_http_request, resolve_intercepted_doh},
    filters::{FilterPipeline, ImmediateHttpResponse, RequestFilterAction, VIRTUAL_LOCAL_API_HOST},
    peel::{
        BoxedUpstreamStream, InboundProxyKind, OutboundDialer, PeeledConnection, PrefixedStream,
        peel_inbound_stream, send_tunnel_established, send_tunnel_rejected,
    },
};

const MAX_BUFFERED_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Shared immutable/lock-free runtime context injected into every connection task.
pub struct PipelineContext {
    pub resolver: Arc<DnsResolver>,
    pub tls: Arc<TlsMitmEngine>,
    pub filters: Arc<FilterPipeline>,
    pub events_tx: broadcast::Sender<FilteringEvent>,
    pub next_session_id: AtomicU64,
    pub next_request_id: AtomicU64,
}

impl std::fmt::Debug for PipelineContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipelineContext").finish()
    }
}

impl PipelineContext {
    /// Creates a new [`PipelineContext`].
    #[must_use]
    pub fn new(
        resolver: Arc<DnsResolver>,
        tls: Arc<TlsMitmEngine>,
        filters: Arc<FilterPipeline>,
    ) -> Self {
        let (events_tx, _) = broadcast::channel(512);
        Self {
            resolver,
            tls,
            filters,
            events_tx,
            next_session_id: AtomicU64::new(1),
            next_request_id: AtomicU64::new(1),
        }
    }

    pub(crate) fn emit_event(&self, event: FilteringEvent) {
        let _ = self.events_tx.send(event);
    }

    fn alloc_session_id(&self) -> u64 {
        self.next_session_id.fetch_add(1, Ordering::Relaxed)
    }

    fn alloc_request_id(&self) -> u64 {
        self.next_request_id.fetch_add(1, Ordering::Relaxed)
    }
}

/// Entry point serving one client stream (from Tier 3 TCP listener or Phase 4 NE flow adapter).
pub async fn serve_client_stream<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    ctx: Arc<PipelineContext>,
    dialer: OutboundDialer,
    default_direct_target: Option<(String, u16)>,
    app_name: Option<String>,
) {
    let session_id = ctx.alloc_session_id();
    let peeled = match peel_inbound_stream(stream, default_direct_target).await {
        Ok(p) => p,
        Err(err) => {
            tracing::debug!(session_id, error = %err, "Inbound proxy peel ended");
            return;
        }
    };

    match peeled {
        PeeledConnection::Tunnel {
            stream,
            target_host,
            target_port,
            kind,
        } => {
            handle_tunnel(session_id, stream, target_host, target_port, kind, ctx, dialer, app_name)
                .await;
        }
        PeeledConnection::PlainHttp {
            stream,
            target_host,
            target_port,
            ..
        } => {
            serve_plain_http_connection(
                session_id,
                stream,
                target_host,
                target_port,
                ctx,
                dialer,
                app_name,
            )
            .await;
        }
        PeeledConnection::Direct {
            stream,
            target_host,
            target_port,
        } => {
            handle_direct_stream(session_id, stream, target_host, target_port, ctx, dialer, app_name)
                .await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_tunnel<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    session_id: u64,
    mut client: PrefixedStream<S>,
    target_host: String,
    target_port: u16,
    kind: InboundProxyKind,
    ctx: Arc<PipelineContext>,
    dialer: OutboundDialer,
    app_name: Option<String>,
) {
    let started = Instant::now();
    let cfg = ctx.filters.config();

    // Always allow virtual LocalAPI domain (`local.adshield.internal`) directly into MITM/local service!
    let is_virtual_local_api = target_host.eq_ignore_ascii_case(VIRTUAL_LOCAL_API_HOST);

    if !is_virtual_local_api {
        // 1. Check `$network` IP/CIDR + DNS blocklist before acknowledging CONNECT/SOCKS5.
        let blocked = check_target_blocked(&ctx, &target_host, target_port, app_name.as_deref(), &dialer);
        if blocked {
            send_tunnel_rejected(&mut client, kind, true).await;
            ctx.emit_event(FilteringEvent {
                session_id,
                request_id: ctx.alloc_request_id(),
                timestamp_ms: now_ms(),
                app_name,
                process_id: None,
                remote_addr: target_host.clone(),
                remote_port: target_port,
                protocol: EventProtocol::Tls,
                domain: target_host,
                url_path: None,
                resource_type: ResourceTypeFlags::OTHER,
                third_party: false,
                action: EventAction::Blocked,
                applied_rules: Vec::new(),
                stealth_flags: 0,
                outbound_proxy_used: dialer.uses_outbound_proxy(),
                elapsed_us: started.elapsed().as_micros() as u64,
                bytes_sent: 0,
                bytes_received: 0,
            });
            return;
        }
    }

    let mitm_allowed = cfg.protection_enabled
        && cfg.https.enabled
        && ctx.tls.is_mitm_ready()
        && (is_virtual_local_api || !ctx.tls.is_excluded(&target_host, app_name.as_deref()));

    if !mitm_allowed {
        // Layer 1 zero-CA mode (or SSL-excluded domain): dial upstream first, fail closed on unreachable proxy!
        let (upstream, used_proxy) = match dialer.dial(&target_host, target_port).await {
            Ok(pair) => pair,
            Err(err) => {
                tracing::debug!(host = %target_host, port = target_port, error = %err, "Tunnel upstream dial failed");
                send_tunnel_rejected(&mut client, kind, false).await;
                return;
            }
        };
        if send_tunnel_established(&mut client, kind).await.is_err() {
            return;
        }
        let anti_dpi_exempt = Arc::new(AtomicBool::new(false));
        let mut wrapped_up = AntiDpiWriter::new(upstream, cfg.stealth.anti_dpi.clone(), anti_dpi_exempt);
        let (sent, recv) = copy_bidirectional(&mut client, &mut wrapped_up)
            .await
            .unwrap_or((0, 0));
        ctx.emit_event(FilteringEvent {
            session_id,
            request_id: ctx.alloc_request_id(),
            timestamp_ms: now_ms(),
            app_name,
            process_id: None,
            remote_addr: target_host.clone(),
            remote_port: target_port,
            protocol: EventProtocol::Tls,
            domain: target_host,
            url_path: None,
            resource_type: ResourceTypeFlags::OTHER,
            third_party: false,
            action: EventAction::Allowed,
            applied_rules: Vec::new(),
            stealth_flags: 0,
            outbound_proxy_used: used_proxy,
            elapsed_us: started.elapsed().as_micros() as u64,
            bytes_sent: sent,
            bytes_received: recv,
        });
        return;
    }

    // Layer 2 explicit HTTPS MITM path: acknowledge tunnel, then peek first bytes to confirm TLS ClientHello.
    if send_tunnel_established(&mut client, kind).await.is_err() {
        return;
    }
    let mut sniff = [0u8; 512];
    let n = match client.read(&mut sniff).await {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let head_bytes = sniff[..n].to_vec();

    // If inner stream is NOT TLS Handshake (0x16 0x03), tunnel raw bytes cleanly (WebSocket/SSH/custom TCP).
    if head_bytes.len() < 3 || head_bytes[0] != 0x16 || head_bytes[1] != 0x03 {
        if let Ok((mut upstream, _)) = dialer.dial(&target_host, target_port).await {
            let mut pref = PrefixedStream::new(head_bytes, client);
            let _ = copy_bidirectional(&mut pref, &mut upstream).await;
        }
        return;
    }

    // Re-check SNI inside ClientHello against SSL exclusions (important when CONNECT used an IP literal!).
    let preview = parse_client_hello_preview(&head_bytes);
    let effective_host = preview
        .as_ref()
        .and_then(|p| p.sni.clone())
        .unwrap_or_else(|| target_host.clone());

    if !effective_host.eq_ignore_ascii_case(VIRTUAL_LOCAL_API_HOST)
        && ctx.tls.is_excluded(&effective_host, app_name.as_deref())
    {
        if let Ok((upstream, _)) = dialer.dial(&target_host, target_port).await {
            let mut wrapped = AntiDpiWriter::new(
                upstream,
                cfg.stealth.anti_dpi.clone(),
                Arc::new(AtomicBool::new(false)),
            );
            let mut pref = PrefixedStream::new(head_bytes, client);
            let _ = copy_bidirectional(&mut pref, &mut wrapped).await;
        }
        return;
    }

    let pref_client = PrefixedStream::new(head_bytes, client);
    run_two_leg_tls_mitm(
        session_id,
        pref_client,
        effective_host,
        target_host,
        target_port,
        ctx,
        dialer,
        app_name,
    )
    .await;
}

async fn handle_direct_stream<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    session_id: u64,
    mut stream: PrefixedStream<S>,
    target_host: String,
    target_port: u16,
    ctx: Arc<PipelineContext>,
    dialer: OutboundDialer,
    app_name: Option<String>,
) {
    let cfg = ctx.filters.config();
    if check_target_blocked(&ctx, &target_host, target_port, app_name.as_deref(), &dialer) {
        return;
    }
    let mut sniff = [0u8; 512];
    let n = match stream.read(&mut sniff).await {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let head = sniff[..n].to_vec();
    if head.len() >= 3 && head[0] == 0x16 && head[1] == 0x03 {
        let sni = parse_client_hello_preview(&head)
            .and_then(|p| p.sni)
            .unwrap_or_else(|| target_host.clone());
        if !sni.eq_ignore_ascii_case(&target_host)
            && check_target_blocked(&ctx, &sni, target_port, app_name.as_deref(), &dialer)
        {
            return;
        }
        let pref = PrefixedStream::new(head, stream);
        if cfg.protection_enabled
            && cfg.https.enabled
            && ctx.tls.is_mitm_ready()
            && (sni.eq_ignore_ascii_case(VIRTUAL_LOCAL_API_HOST)
                || !ctx.tls.is_excluded(&sni, app_name.as_deref()))
        {
            run_two_leg_tls_mitm(session_id, pref, sni, target_host, target_port, ctx, dialer, app_name).await;
            return;
        }
        if let Ok((upstream, _)) = dialer.dial(&target_host, target_port).await {
            let mut wrapped = AntiDpiWriter::new(
                upstream,
                cfg.stealth.anti_dpi.clone(),
                Arc::new(AtomicBool::new(false)),
            );
            let mut pref = pref;
            let _ = copy_bidirectional(&mut pref, &mut wrapped).await;
        }
        return;
    }

    // Plain TCP / non-TLS passthrough
    if let Ok((mut upstream, _)) = dialer.dial(&target_host, target_port).await {
        let mut pref = PrefixedStream::new(head, stream);
        let _ = copy_bidirectional(&mut pref, &mut upstream).await;
    }
}

/// Executes the full two-leg TLS MITM handshake:
/// 1. `LazyConfigAcceptor` pauses client at `ClientHello`.
/// 2. Dials upstream (`OutboundDialer` + `AntiDpiWriter`) + runs upstream `rustls` with
///    `Stage1CertVerifier` + cached `ECHConfigList`.
/// 3. Runs `verify_peer_async` (Stage 2: OCSP / CT / CRLite / EV) **before** minting the leaf cert!
/// 4. Completes client handshake with minted leaf cert matching upstream ALPN (`h2` or `http/1.1`),
///    then serves HTTP/1.1 Keep-Alive & HTTP/2 over `hyper` through `DohInterceptUnit` + 10-stage filters.
#[allow(clippy::too_many_arguments)]
async fn run_two_leg_tls_mitm<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    session_id: u64,
    client_stream: S,
    sni_host: String,
    connect_host: String,
    target_port: u16,
    ctx: Arc<PipelineContext>,
    dialer: OutboundDialer,
    app_name: Option<String>,
) {
    let cfg = ctx.filters.config();

    // Step 1: Pause client handshake at ClientHello via LazyConfigAcceptor.
    let (start_handshake, ch_summary) = match TlsMitmEngine::accept_lazy(client_stream).await {
        Ok(res) => res,
        Err(err) => {
            tracing::debug!(session_id, host = %sni_host, error = %err, "LazyConfigAcceptor failed");
            return;
        }
    };
    let effective_host = ch_summary.sni.unwrap_or(sni_host);

    // Special case: virtual LocalAPI domain (`https://local.adshield.internal`) is served 100% locally!
    if effective_host.eq_ignore_ascii_case(VIRTUAL_LOCAL_API_HOST) {
        let Ok(srv_cfg) = ctx
            .tls
            .build_client_server_config(&effective_host, None, Some(b"http/1.1"))
        else {
            return;
        };
        let Ok(client_tls) = start_handshake.into_stream(srv_cfg).await else {
            return;
        };
        serve_local_api_https_connection(session_id, client_tls, effective_host, ctx, app_name).await;
        return;
    }

    // Step 2: Dial upstream (with AntiDpiWriter outer wrapper) & perform Stage 1 upstream TLS handshake.
    let (raw_up, used_proxy) = match dialer.dial(&connect_host, target_port).await {
        Ok(res) => res,
        Err(err) => {
            tracing::debug!(session_id, host = %effective_host, error = %err, "MITM upstream dial failed");
            return;
        }
    };

    let anti_dpi_exempt = Arc::new(AtomicBool::new(false));
    let wrapped_up = AntiDpiWriter::new(raw_up, cfg.stealth.anti_dpi.clone(), Arc::clone(&anti_dpi_exempt));

    let desired_alpns: Vec<Vec<u8>> = if ch_summary.alpns.iter().any(|a| a == "h2") {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    let ech_bytes = if cfg.https.enable_upstream_ech {
        ctx.resolver.cached_ech_config(&effective_host)
    } else {
        None
    };

    let up_setup = match ctx.tls.build_upstream_client_config(
        desired_alpns,
        ech_bytes.as_deref(),
        cfg.https.enable_tls13,
        cfg.https.crlite_enabled,
    ) {
        Ok(res) => res,
        Err(err) => {
            tracing::warn!(session_id, host = %effective_host, error = %err, "Upstream TLS config error");
            return;
        }
    };
    let evidence_slot = up_setup.evidence_slot;

    let Ok(server_name) = ServerName::try_from(effective_host.clone()) else {
        return;
    };
    let connector = TlsConnector::from(up_setup.client_config);
    let upstream_tls = match connector.connect(server_name, wrapped_up).await {
        Ok(s) => s,
        Err(err) => {
            tracing::debug!(session_id, host = %effective_host, error = %err, "Upstream TLS connect/Stage1 failed");
            return;
        }
    };

    // Step 3: Stage 2 async verification (OCSP / CT / CRLite / EV) BEFORE minting leaf or sending HTTP!
    let evidence = evidence_slot.lock().clone();
    if let Some(ref ev) = evidence {
        let stage2_cfg = Stage2PolicyConfig {
            ocsp_check_enabled: cfg.https.ocsp_check_enabled,
            allow_network_ocsp: true,
            enforce_certificate_transparency: cfg.https.enforce_certificate_transparency,
            crlite_enabled: cfg.https.crlite_enabled,
            filter_ev_certificates: cfg.https.filter_ev_certificates,
            always_filter_ev_domains: cfg.https.always_filter_ev_domains.clone(),
            ..Stage2PolicyConfig::default()
        };
        match verify_peer_async(
            ev,
            &effective_host,
            &stage2_cfg,
            &ctx.tls.crlite(),
            &ctx.tls.ocsp_cache(),
        )
        .await
        {
            Ok(Stage2Verdict::Approved) => {}
            Ok(Stage2Verdict::BypassEv) => {
                tracing::debug!(host = %effective_host, "Stage 2 EV policy bypassed MITM");
                return;
            }
            Err(err) => {
                tracing::warn!(host = %effective_host, error = %err, "Stage 2 upstream cert check rejected connection");
                return;
            }
        }
    }

    let negotiated_alpn = upstream_tls
        .get_ref()
        .1
        .alpn_protocol()
        .map(<[u8]>::to_vec);
    let is_h2 = negotiated_alpn.as_deref() == Some(b"h2");

    // Step 4: Mint/fetch leaf cert and finish client-side TLS handshake.
    let Ok(srv_cfg) = ctx.tls.build_client_server_config(
        &effective_host,
        evidence.as_ref(),
        negotiated_alpn.as_deref(),
    ) else {
        return;
    };
    let client_tls = match start_handshake.into_stream(srv_cfg).await {
        Ok(s) => s,
        Err(err) => {
            tracing::debug!(host = %effective_host, error = %err, "Client TLS accept failed");
            return;
        }
    };

    // Step 5: Open upstream hyper HTTP/1.1 or HTTP/2 sender and serve client HTTP/1.1 Keep-Alive or HTTP/2.
    let upstream_sender = match UpstreamHttpSender::connect(upstream_tls, is_h2).await {
        Ok(s) => Arc::new(s),
        Err(err) => {
            tracing::debug!(host = %effective_host, error = %err, "Upstream hyper handshake failed");
            return;
        }
    };

    let io = TokioIo::new(client_tls);
    let svc_ctx = Arc::clone(&ctx);
    let svc_host = effective_host.clone();
    let svc_app = app_name.clone();
    let svc_exempt = Arc::clone(&anti_dpi_exempt);
    let proto = if is_h2 {
        EventProtocol::Http2
    } else {
        EventProtocol::Http1
    };

    let service = service_fn(move |req: Request<Incoming>| {
        let ctx = Arc::clone(&svc_ctx);
        let host = svc_host.clone();
        let app = svc_app.clone();
        let sender = Arc::clone(&upstream_sender);
        let exempt = Arc::clone(&svc_exempt);
        async move {
            handle_filtered_http_request(
                session_id,
                "https",
                host,
                target_port,
                proto,
                used_proxy,
                req,
                Some(sender),
                ctx,
                app,
                exempt,
            )
            .await
        }
    });

    let builder = hyper_auto::Builder::new(TokioExecutor::new());
    let _ = builder.serve_connection(io, service).await;
}

/// Serves `https://local.adshield.internal` 100% locally via `#9 BrowserApiFilter`.
async fn serve_local_api_https_connection<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    session_id: u64,
    client_tls: S,
    host: String,
    ctx: Arc<PipelineContext>,
    app_name: Option<String>,
) {
    let io = TokioIo::new(client_tls);
    let exempt = Arc::new(AtomicBool::new(true));
    let service = service_fn(move |req: Request<Incoming>| {
        let ctx = Arc::clone(&ctx);
        let host = host.clone();
        let app = app_name.clone();
        let exempt = Arc::clone(&exempt);
        async move {
            handle_filtered_http_request(
                session_id,
                "https",
                host,
                443,
                EventProtocol::Http1,
                false,
                req,
                None,
                ctx,
                app,
                exempt,
            )
            .await
        }
    });
    let builder = hyper_auto::Builder::new(TokioExecutor::new());
    let _ = builder.serve_connection(io, service).await;
}

struct CachedUpstreamConn {
    host: String,
    port: u16,
    sender: Arc<UpstreamHttpSender>,
    used_proxy: bool,
}

/// Serves a plain HTTP/1.1 Keep-Alive connection (zero-CA or Tier 3 system proxy) through the
/// full 10-stage `FilterPipeline`, reusing persistent upstream connections across requests!
async fn serve_plain_http_connection<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    session_id: u64,
    client_stream: S,
    default_host: String,
    default_port: u16,
    ctx: Arc<PipelineContext>,
    dialer: OutboundDialer,
    app_name: Option<String>,
) {
    let io = TokioIo::new(client_stream);
    let exempt = Arc::new(AtomicBool::new(false));
    let cached_up: Arc<AsyncMutex<Option<CachedUpstreamConn>>> = Arc::new(AsyncMutex::new(None));

    let service = service_fn(move |req: Request<Incoming>| {
        let ctx = Arc::clone(&ctx);
        let def_host = default_host.clone();
        let dialer = dialer.clone();
        let app = app_name.clone();
        let exempt = Arc::clone(&exempt);
        let cached_up = Arc::clone(&cached_up);

        async move {
            let (req_host, req_port) = extract_request_host_port(&req, &def_host, default_port);
            if req_host.eq_ignore_ascii_case(VIRTUAL_LOCAL_API_HOST) {
                return handle_filtered_http_request(
                    session_id,
                    "http",
                    req_host,
                    req_port,
                    EventProtocol::Http1,
                    false,
                    req,
                    None,
                    ctx,
                    app,
                    exempt,
                )
                .await;
            }

            // Check DNS / `$network` block before dialing upstream.
            if check_target_blocked(&ctx, &req_host, req_port, app.as_deref(), &dialer) {
                return Ok(build_hyper_response(ImmediateHttpResponse {
                    status: StatusCode::FORBIDDEN,
                    content_type: "text/plain; charset=utf-8".to_owned(),
                    body: b"Blocked by AdShield".to_vec(),
                    extra_headers: vec![("X-AdShield-Blocked".to_owned(), "dns".to_owned())],
                }));
            }

            // Reuse upstream HTTP/1.1 Keep-Alive connection when targeting the same host:port.
            let sender_pair: Option<(Arc<UpstreamHttpSender>, bool)> = {
                let mut guard = cached_up.lock().await;
                if let Some(ref c) = *guard
                    && c.host.eq_ignore_ascii_case(&req_host)
                    && c.port == req_port
                {
                    Some((Arc::clone(&c.sender), c.used_proxy))
                } else {
                    *guard = None;
                    None
                }
            };

            let (sender, used_proxy) = match sender_pair {
                Some(pair) => pair,
                None => {
                    let cfg = ctx.filters.config();
                    let (raw_up, used_p) = match dialer.dial(&req_host, req_port).await {
                        Ok(r) => r,
                        Err(_) => {
                            return Ok(build_hyper_response(ImmediateHttpResponse {
                                status: StatusCode::BAD_GATEWAY,
                                content_type: "text/plain; charset=utf-8".to_owned(),
                                body: b"Bad Gateway".to_vec(),
                                extra_headers: Vec::new(),
                            }));
                        }
                    };
                    let wrapped = AntiDpiWriter::new(
                        raw_up,
                        cfg.stealth.anti_dpi,
                        Arc::clone(&exempt),
                    );
                    match UpstreamHttpSender::connect(wrapped, false).await {
                        Ok(s) => {
                            let arc_s = Arc::new(s);
                            *cached_up.lock().await = Some(CachedUpstreamConn {
                                host: req_host.clone(),
                                port: req_port,
                                sender: Arc::clone(&arc_s),
                                used_proxy: used_p,
                            });
                            (arc_s, used_p)
                        }
                        Err(_) => {
                            return Ok(build_hyper_response(ImmediateHttpResponse {
                                status: StatusCode::BAD_GATEWAY,
                                content_type: "text/plain; charset=utf-8".to_owned(),
                                body: b"Upstream HTTP handshake failed".to_vec(),
                                extra_headers: Vec::new(),
                            }));
                        }
                    }
                }
            };

            handle_filtered_http_request(
                session_id,
                "http",
                req_host,
                req_port,
                EventProtocol::Http1,
                used_proxy,
                req,
                Some(sender),
                ctx,
                app,
                exempt,
            )
            .await
        }
    });

    let builder = hyper_auto::Builder::new(TokioExecutor::new());
    let _ = builder.serve_connection(io, service).await;
}

/// Core per-request handler shared across HTTP/1.1 Keep-Alive, HTTP/2, and LocalAPI.
#[allow(clippy::too_many_arguments)]
async fn handle_filtered_http_request(
    session_id: u64,
    scheme: &str,
    host: String,
    target_port: u16,
    protocol: EventProtocol,
    used_proxy: bool,
    req: Request<Incoming>,
    upstream_sender: Option<Arc<UpstreamHttpSender>>,
    ctx: Arc<PipelineContext>,
    app_name: Option<String>,
    anti_dpi_exempt: Arc<AtomicBool>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let started = Instant::now();
    let request_id = ctx.alloc_request_id();
    let cfg: ServiceConfig = ctx.filters.config();

    let (mut parts, incoming_body) = req.into_parts();
    normalize_origin_form_uri(&mut parts.uri, &host, &mut parts.headers);
    strip_proxy_hop_headers(&mut parts.headers);

    let req_body = collect_body_bounded(incoming_body, MAX_BUFFERED_HTTP_BODY_BYTES).await;
    let bytes_sent = req_body.len() as u64;

    // 1. In-process RFC 8484 DoH Interception (`DohInterceptUnit`)
    if cfg.protection_enabled
        && cfg.dns.enabled
        && cfg.dns.filter_browser_doh
        && is_doh_http_request(&parts.method, &parts.uri, &parts.headers)
        && let Some(doh_query) =
            extract_doh_wire_query(&parts.method, &parts.uri, &parts.headers, &req_body)
    {
        let doh_resp = resolve_intercepted_doh(&ctx.resolver, &doh_query).await;
        let resp_len = doh_resp.wire_response.len() as u64;
        ctx.emit_event(FilteringEvent {
            session_id,
            request_id,
            timestamp_ms: now_ms(),
            app_name,
            process_id: None,
            remote_addr: host.clone(),
            remote_port: target_port,
            protocol: EventProtocol::Doh,
            domain: host,
            url_path: Some(parts.uri.path().to_owned()),
            resource_type: ResourceTypeFlags::XMLHTTPREQUEST,
            third_party: false,
            action: EventAction::Allowed,
            applied_rules: Vec::new(),
            stealth_flags: 0,
            outbound_proxy_used: false,
            elapsed_us: started.elapsed().as_micros() as u64,
            bytes_sent,
            bytes_received: resp_len,
        });
        return Ok(build_hyper_response(ImmediateHttpResponse {
            status: doh_resp.status,
            content_type: "application/dns-message".to_owned(),
            body: doh_resp.wire_response,
            extra_headers: vec![("Cache-Control".to_owned(), doh_resp.cache_control)],
        }));
    }

    // 2. Request-side 10-stage FilterPipeline (`#9`, `#1`, `#6`, `#2`, `#3`, `#7`)
    let action = ctx.filters.process_request(
        scheme,
        &host,
        &parts.method,
        &mut parts.uri,
        &mut parts.headers,
        &req_body,
        app_name.as_deref(),
        &anti_dpi_exempt,
    );

    let state = match action {
        RequestFilterAction::Respond {
            response,
            blocked,
            redirected,
            applied_rules,
            stealth_flags,
        } => {
            if cfg.diagnostics.har_recording_enabled {
                ctx.filters.har().record_entry(
                    &parts.method,
                    &format!("{scheme}://{host}{}", parts.uri),
                    response.status,
                    started.elapsed().as_secs_f64() * 1000.0,
                    response.body.len(),
                );
            }
            let event_action = if redirected {
                EventAction::Redirected
            } else if blocked {
                EventAction::Blocked
            } else {
                EventAction::Allowed
            };
            ctx.emit_event(FilteringEvent {
                session_id,
                request_id,
                timestamp_ms: now_ms(),
                app_name,
                process_id: None,
                remote_addr: host.clone(),
                remote_port: target_port,
                protocol,
                domain: host,
                url_path: Some(parts.uri.to_string()),
                resource_type: ResourceTypeFlags::OTHER,
                third_party: false,
                action: event_action,
                applied_rules,
                stealth_flags,
                outbound_proxy_used: false,
                elapsed_us: started.elapsed().as_micros() as u64,
                bytes_sent,
                bytes_received: response.body.len() as u64,
            });
            return Ok(build_hyper_response(response));
        }
        RequestFilterAction::Continue { state } => state,
    };

    // 3. Forward modified request upstream
    let Some(sender) = upstream_sender else {
        return Ok(build_hyper_response(ImmediateHttpResponse {
            status: StatusCode::BAD_GATEWAY,
            content_type: "text/plain; charset=utf-8".to_owned(),
            body: b"No upstream transport".to_vec(),
            extra_headers: Vec::new(),
        }));
    };

    let mut up_req = Request::from_parts(parts, Full::new(Bytes::from(req_body)));
    if up_req.headers().get(header::HOST).is_none()
        && let Ok(hv) = HeaderValue::from_str(&host)
    {
        up_req.headers_mut().insert(header::HOST, hv);
    }

    let up_resp = match sender.send_request(up_req).await {
        Ok(r) => r,
        Err(err) => {
            tracing::debug!(host = %host, error = %err, "Upstream HTTP send_request failed");
            return Ok(build_hyper_response(ImmediateHttpResponse {
                status: StatusCode::BAD_GATEWAY,
                content_type: "text/plain; charset=utf-8".to_owned(),
                body: b"Upstream request failed".to_vec(),
                extra_headers: Vec::new(),
            }));
        }
    };

    let (mut resp_parts, resp_incoming) = up_resp.into_parts();
    let raw_resp_body = collect_body_bounded(resp_incoming, MAX_BUFFERED_HTTP_BODY_BYTES).await;

    // 4. Response-side 10-stage FilterPipeline (`#7`, `$csp`/`$cookie`, `#4 ContentFilter`, `#5 HtmlFilter`)
    let resp_res = ctx
        .filters
        .process_response(&state, &mut resp_parts.headers, raw_resp_body);

    if cfg.diagnostics.har_recording_enabled {
        ctx.filters.har().record_entry(
            &http::Method::GET,
            &state.full_url,
            resp_parts.status,
            started.elapsed().as_secs_f64() * 1000.0,
            resp_res.body.len(),
        );
    }

    let event_action = if state.modified_request || resp_res.modified {
        EventAction::Modified
    } else {
        EventAction::Allowed
    };
    ctx.emit_event(FilteringEvent {
        session_id,
        request_id,
        timestamp_ms: now_ms(),
        app_name,
        process_id: None,
        remote_addr: host.clone(),
        remote_port: target_port,
        protocol,
        domain: host,
        url_path: Some(state.full_url),
        resource_type: ResourceTypeFlags::OTHER,
        third_party: false,
        action: event_action,
        applied_rules: state.eval.applied_rules,
        stealth_flags: state.stealth_flags,
        outbound_proxy_used: used_proxy,
        elapsed_us: started.elapsed().as_micros() as u64,
        bytes_sent,
        bytes_received: resp_res.body.len() as u64,
    });

    Ok(Response::from_parts(
        resp_parts,
        Full::new(Bytes::from(resp_res.body)),
    ))
}

/// Checks `$network` IP/CIDR rules + `DnsResolver::evaluate_proxy_target_with_port` (recording telemetry).
fn check_target_blocked(
    ctx: &PipelineContext,
    host: &str,
    port: u16,
    app_name: Option<&str>,
    dialer: &OutboundDialer,
) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>()
        && ctx.filters.evaluate_network_target(ip, port, app_name).is_blocked()
    {
        return true;
    }
    let route = if dialer.uses_outbound_proxy() {
        "Proxy → Outbound"
    } else {
        "Direct"
    };
    ctx.resolver
        .evaluate_proxy_target_with_port(host, port, None, DnsRecordType::A, route)
        .blocked
}

/// Unified upstream HTTP/1.1 or HTTP/2 `hyper` client sender.
enum UpstreamHttpSender {
    Http1(AsyncMutex<hyper::client::conn::http1::SendRequest<Full<Bytes>>>),
    Http2(hyper::client::conn::http2::SendRequest<Full<Bytes>>),
}

impl UpstreamHttpSender {
    async fn connect<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        stream: S,
        is_h2: bool,
    ) -> Result<Self, ProxyError> {
        let io = TokioIo::new(stream);
        if is_h2 {
            let (sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                .await
                .map_err(|e| ProxyError::Upstream(format!("upstream H2 handshake failed: {e}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok(Self::Http2(sender))
        } else {
            let (sender, conn) = hyper::client::conn::http1::handshake(io)
                .await
                .map_err(|e| ProxyError::Upstream(format!("upstream H1 handshake failed: {e}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok(Self::Http1(AsyncMutex::new(sender)))
        }
    }

    async fn send_request(
        &self,
        mut req: Request<Full<Bytes>>,
    ) -> Result<Response<Incoming>, hyper::Error> {
        match self {
            Self::Http1(lock) => {
                let mut guard = lock.lock().await;
                guard.ready().await?;
                guard.send_request(req).await
            }
            Self::Http2(sender) => {
                // HTTP/2 requires `:scheme` + `:authority` (no `Host` conflict / absolute-URI needed).
                if req.uri().scheme().is_none()
                    && let Some(host_hdr) = req
                        .headers()
                        .get(header::HOST)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned)
                {
                    let pq = req.uri().path_and_query().map_or("/", |p| p.as_str());
                    if let Ok(full_uri) = format!("https://{host_hdr}{pq}").parse::<Uri>() {
                        *req.uri_mut() = full_uri;
                    }
                    req.headers_mut().remove(header::HOST);
                }
                let mut cloned = sender.clone();
                cloned.ready().await?;
                cloned.send_request(req).await
            }
        }
    }
}

fn build_hyper_response(imm: ImmediateHttpResponse) -> Response<Full<Bytes>> {
    let mut builder = Response::builder()
        .status(imm.status)
        .header(header::CONTENT_TYPE, imm.content_type)
        .header(header::CONTENT_LENGTH, imm.body.len());
    for (k, v) in imm.extra_headers {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            builder = builder.header(hn, hv);
        }
    }
    builder
        .body(Full::new(Bytes::from(imm.body)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

async fn collect_body_bounded(mut body: Incoming, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(Ok(frame)) = body.frame().await {
        if let Some(data) = frame.data_ref() {
            if out.len().saturating_add(data.len()) > max_bytes {
                break;
            }
            out.extend_from_slice(data);
        }
    }
    out
}

fn extract_request_host_port(req: &Request<Incoming>, def_host: &str, def_port: u16) -> (String, u16) {
    if let Some(h) = req.uri().host() {
        return (h.to_ascii_lowercase(), req.uri().port_u16().unwrap_or(80));
    }
    if let Some(host_hdr) = req.headers().get(header::HOST).and_then(|v| v.to_str().ok())
        && let Ok((h, p)) = crate::peel::parse_authority_host_port(host_hdr, 80)
    {
        return (h, p);
    }
    (def_host.to_owned(), def_port)
}

fn normalize_origin_form_uri(uri: &mut Uri, host: &str, headers: &mut HeaderMap) {
    if uri.scheme().is_some() {
        let pq = uri.path_and_query().map_or("/", |p| p.as_str());
        if let Ok(origin) = pq.parse::<Uri>() {
            *uri = origin;
        }
    }
    if headers.get(header::HOST).is_none()
        && let Ok(hv) = HeaderValue::from_str(host)
    {
        headers.insert(header::HOST, hv);
    }
}

fn strip_proxy_hop_headers(headers: &mut HeaderMap) {
    headers.remove("proxy-connection");
    headers.remove("proxy-authorization");
}

/// Ensures `BoxedUpstreamStream` stays cleanly usable across modules.
#[allow(dead_code)]
fn _assert_upstream_stream_send(_s: &BoxedUpstreamStream) {}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
