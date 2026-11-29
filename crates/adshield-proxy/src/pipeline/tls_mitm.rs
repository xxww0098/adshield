//! Two-leg TLS 1.3 MITM (`LazyConfigAcceptor` -> Stage 1+2 verification -> leaf minting)
//! and unified upstream HTTP/1.1 + HTTP/2 sender.

use std::sync::{Arc, atomic::AtomicBool};

use adshield_proto::EventProtocol;
use adshield_tls::{Stage2PolicyConfig, Stage2Verdict, TlsMitmEngine, verify_peer_async};
use http::{Request, Response, Uri, header};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto as hyper_auto,
};
use rustls::pki_types::ServerName;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Mutex as AsyncMutex,
};
use tokio_rustls::TlsConnector;

use super::{
    PipelineContext, ProxyBody,
    http_session::{UpstreamTransport, handle_filtered_http_request},
};
use crate::{
    ProxyError,
    antidpi::AntiDpiWriter,
    filters::VIRTUAL_LOCAL_API_HOST,
    peel::OutboundDialer,
};

/// Executes the full two-leg TLS MITM handshake:
/// 1. `LazyConfigAcceptor` pauses client at `ClientHello`.
/// 2. Dials upstream (`OutboundDialer` + `AntiDpiWriter`) + runs upstream `rustls` with
///    `Stage1CertVerifier` + cached `ECHConfigList`.
/// 3. Runs `verify_peer_async` (Stage 2: OCSP / CT / CRLite / EV) **before** minting the leaf cert!
/// 4. Completes client handshake with minted leaf cert matching upstream ALPN (`h2` or `http/1.1`),
///    then serves HTTP/1.1 Keep-Alive & HTTP/2 over `hyper` through `DohInterceptUnit` + 10-stage filters.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_two_leg_tls_mitm<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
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

    // Evaluate `$stealth` / `$document` exemption BEFORE upstream TLS handshake starts!
    let is_exempt = ctx
        .filters
        .is_anti_dpi_exempt(&effective_host, app_name.as_deref())
        || (!effective_host.eq_ignore_ascii_case(&connect_host)
            && ctx
                .filters
                .is_anti_dpi_exempt(&connect_host, app_name.as_deref()));
    let anti_dpi_exempt = Arc::new(AtomicBool::new(is_exempt));
    let wrapped_up =
        AntiDpiWriter::new(raw_up, cfg.stealth.anti_dpi.clone(), Arc::clone(&anti_dpi_exempt));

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
                UpstreamTransport::Fixed(sender),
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
                UpstreamTransport::None,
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

/// Unified upstream HTTP/1.1 or HTTP/2 `hyper` client sender.
pub(super) enum UpstreamHttpSender {
    Http1(AsyncMutex<hyper::client::conn::http1::SendRequest<ProxyBody>>),
    Http2(hyper::client::conn::http2::SendRequest<ProxyBody>),
}

impl UpstreamHttpSender {
    pub(super) async fn connect<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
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

    pub(super) async fn is_closed(&self) -> bool {
        match self {
            Self::Http1(lock) => lock.lock().await.is_closed(),
            Self::Http2(sender) => sender.is_closed(),
        }
    }

    /// Sends `req` upstream, returning `Err((err, failed_before_send))` where `failed_before_send`
    /// is `true` when `ready()` failed before any request bytes were written to the transport.
    pub(super) async fn send_request_checked(
        &self,
        mut req: Request<ProxyBody>,
    ) -> Result<Response<Incoming>, (hyper::Error, bool)> {
        match self {
            Self::Http1(lock) => {
                let mut guard = lock.lock().await;
                guard.ready().await.map_err(|e| (e, true))?;
                guard.send_request(req).await.map_err(|e| (e, false))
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
                cloned.ready().await.map_err(|e| (e, true))?;
                cloned.send_request(req).await.map_err(|e| (e, false))
            }
        }
    }
}
