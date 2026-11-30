//! Two-pass `Peel -> Filter -> Wrap` HTTP/1.1 Keep-Alive + HTTP/2 + HTTPS MITM stream engine.

mod http_session;
mod tls_mitm;

use std::{
    collections::VecDeque,
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use adshield_dns::DnsResolver;
use adshield_filter::DnsRecordType;
use adshield_proto::{EventAction, EventProtocol, FilteringEvent, ResourceTypeFlags};
use adshield_tls::{TlsMitmEngine, parse_client_hello_preview};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, Uri, header};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, copy_bidirectional},
    sync::broadcast,
};

use self::{http_session::serve_plain_http_connection, tls_mitm::run_two_leg_tls_mitm};
use crate::{
    ProxyError,
    antidpi::AntiDpiWriter,
    filters::{FilterPipeline, ImmediateHttpResponse, VIRTUAL_LOCAL_API_HOST},
    peel::{
        BoxedUpstreamStream, InboundProxyKind, OutboundDialer, PeeledConnection, PrefixedStream,
        peel_inbound_stream, send_tunnel_established, send_tunnel_rejected,
    },
};

pub(super) const MAX_BUFFERED_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum bytes accumulated when sniffing a TLS ClientHello record (`5 + 16 KiB` RFC 8446 max).
pub(super) const MAX_TLS_CLIENT_HELLO_SNIFF_BYTES: usize = 16 * 1024 + 5;
const TLS_CLIENT_HELLO_SNIFF_TIMEOUT: Duration = Duration::from_secs(10);

/// Unified boxed HTTP body supporting both buffered rewritten payloads and zero-truncation
/// streaming pass-through of arbitrary-size responses/requests.
pub(super) type ProxyBody = BoxBody<Bytes, hyper::Error>;

/// Wraps an already-buffered byte payload into a [`ProxyBody`].
pub(super) fn full_proxy_body(bytes: impl Into<Bytes>) -> ProxyBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

/// Streams already-collected prefix chunks followed seamlessly by the remaining `Incoming` body
/// (used when a chunked response/request unexpectedly crosses the 16 MiB inspection cap so we
/// never silently truncate data or corrupt `Content-Length`).
pub(super) struct PrefixedIncomingBody {
    prefix: VecDeque<Bytes>,
    rest: Option<Incoming>,
    pending_err: Option<hyper::Error>,
}

impl Body for PrefixedIncomingBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(chunk) = self.prefix.pop_front() {
            return Poll::Ready(Some(Ok(Frame::data(chunk))));
        }
        if let Some(err) = self.pending_err.take() {
            return Poll::Ready(Some(Err(err)));
        }
        if let Some(rest) = self.rest.as_mut() {
            return Pin::new(rest).poll_frame(cx);
        }
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        self.prefix.is_empty()
            && self.pending_err.is_none()
            && self.rest.as_ref().is_none_or(Body::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        let pref_len = self.prefix.iter().map(Bytes::len).sum::<usize>() as u64;
        let mut out = SizeHint::new();
        if let Some(ref rest) = self.rest {
            let rest_hint = rest.size_hint();
            out.set_lower(rest_hint.lower().saturating_add(pref_len));
            if let Some(upper) = rest_hint.upper() {
                out.set_upper(upper.saturating_add(pref_len));
            }
        } else {
            out.set_exact(pref_len);
        }
        out
    }
}

/// Result of attempting to collect an `Incoming` HTTP body within `max_bytes`.
pub(super) enum CollectedBody {
    /// Entire body fit within `max_bytes` cleanly.
    Complete(Vec<u8>),
    /// Body exceeded `max_bytes` or hit a stream error; caller MUST stream it through untouched.
    Stream(ProxyBody),
}

/// Collects an `Incoming` body up to `max_bytes`. If the stream exceeds `max_bytes`, returns a
/// [`CollectedBody::Stream`] that seamlessly yields all already-buffered chunks followed by the
/// rest of `body` with ZERO truncation!
pub(super) async fn collect_body_or_stream(mut body: Incoming, max_bytes: usize) -> CollectedBody {
    let mut chunks: VecDeque<Bytes> = VecDeque::new();
    let mut total_len = 0usize;

    while let Some(frame_res) = body.frame().await {
        match frame_res {
            Ok(frame) => {
                if let Ok(data) = frame.into_data() {
                    if data.is_empty() {
                        continue;
                    }
                    if total_len.saturating_add(data.len()) > max_bytes {
                        chunks.push_back(data);
                        return CollectedBody::Stream(
                            PrefixedIncomingBody {
                                prefix: chunks,
                                rest: Some(body),
                                pending_err: None,
                            }
                            .boxed(),
                        );
                    }
                    total_len += data.len();
                    chunks.push_back(data);
                }
            }
            Err(err) => {
                return CollectedBody::Stream(
                    PrefixedIncomingBody {
                        prefix: chunks,
                        rest: None,
                        pending_err: Some(err),
                    }
                    .boxed(),
                );
            }
        }
    }

    let mut out = Vec::with_capacity(total_len);
    for chunk in chunks {
        out.extend_from_slice(&chunk);
    }
    CollectedBody::Complete(out)
}

/// Accumulates the complete initial TLS ClientHello record (`5 + rec_len`, capped at
/// [`MAX_TLS_CLIENT_HELLO_SNIFF_BYTES`]) across arbitrarily fragmented reads (including 1-byte
/// `PrefixedStream` prefixes and >1.6 KiB post-quantum `X25519MLKEM768` ClientHellos).
///
/// Exits immediately without waiting for more bytes when the stream is clearly non-TLS
/// (first byte != `0x16`, second byte != `0x03`, or handshake type != `0x01`).
pub(crate) async fn read_tls_client_hello_head<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<Vec<u8>, ProxyError> {
    let deadline = tokio::time::Instant::now() + TLS_CLIENT_HELLO_SNIFF_TIMEOUT;
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 2048];

    loop {
        let max_read = if buf.len() >= 5 {
            let rec_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
            let target_len = (5 + rec_len).min(MAX_TLS_CLIENT_HELLO_SNIFF_BYTES);
            if buf.len() >= target_len {
                break;
            }
            (target_len - buf.len()).min(tmp.len())
        } else {
            (MAX_TLS_CLIENT_HELLO_SNIFF_BYTES - buf.len()).min(tmp.len())
        };

        if max_read == 0 {
            break;
        }

        let n = match tokio::time::timeout_at(deadline, stream.read(&mut tmp[..max_read])).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(ProxyError::Io(e)),
            Err(_) => {
                return Err(ProxyError::Timeout(
                    "reading TLS ClientHello head timed out",
                ));
            }
        };

        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);

        if buf[0] != 0x16 {
            break;
        }
        if buf.len() >= 2 && buf[1] != 0x03 {
            break;
        }
        if buf.len() >= 6 && buf[5] != 0x01 {
            break;
        }
    }

    Ok(buf)
}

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
    /// Creates a new [`PipelineContext`] and binds `tls` dynamically into `filters` so
    /// `/cert.cer` always serves the live Root CA DER.
    #[must_use]
    pub fn new(
        resolver: Arc<DnsResolver>,
        tls: Arc<TlsMitmEngine>,
        filters: Arc<FilterPipeline>,
    ) -> Self {
        filters.bind_tls_engine(Arc::clone(&tls));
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
    let dialer = dialer.with_resolver_if_absent(Arc::clone(&ctx.resolver));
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
            handle_tunnel(
                session_id,
                stream,
                target_host,
                target_port,
                kind,
                ctx,
                dialer,
                app_name,
            )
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
            handle_direct_stream(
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
        let blocked = check_target_blocked(
            &ctx,
            &target_host,
            target_port,
            app_name.as_deref(),
            &dialer,
        );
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
            Err(ProxyError::Blocked(_)) => {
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
                    outbound_proxy_used: false,
                    elapsed_us: started.elapsed().as_micros() as u64,
                    bytes_sent: 0,
                    bytes_received: 0,
                });
                return;
            }
            Err(err) => {
                tracing::debug!(host = %target_host, port = target_port, error = %err, "Tunnel upstream dial failed");
                send_tunnel_rejected(&mut client, kind, false).await;
                return;
            }
        };
        if send_tunnel_established(&mut client, kind).await.is_err() {
            return;
        }
        // Evaluate `$stealth` / `$document` exemption BEFORE forwarding the ClientHello!
        let anti_dpi_exempt = Arc::new(AtomicBool::new(
            ctx.filters
                .is_anti_dpi_exempt(&target_host, app_name.as_deref()),
        ));
        let mut wrapped_up =
            AntiDpiWriter::new(upstream, cfg.stealth.anti_dpi.clone(), anti_dpi_exempt);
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

    // Layer 2 explicit HTTPS MITM path: acknowledge tunnel, then accumulate the complete
    // ClientHello record (handling fragmentation and >1.6 KiB PQ key_share extensions).
    if send_tunnel_established(&mut client, kind).await.is_err() {
        return;
    }
    let Ok(head_bytes) = read_tls_client_hello_head(&mut client).await else {
        return;
    };
    if head_bytes.is_empty() {
        return;
    }

    // If inner stream is NOT TLS Handshake (0x16 0x03), tunnel raw bytes cleanly (WebSocket/SSH/custom TCP).
    if head_bytes.len() < 5 || head_bytes[0] != 0x16 || head_bytes[1] != 0x03 {
        if let Ok((mut upstream, _)) = dialer.dial(&target_host, target_port).await {
            let mut pref = PrefixedStream::new(head_bytes, client);
            let _ = copy_bidirectional(&mut pref, &mut upstream).await;
        }
        return;
    }

    // Re-check SNI inside ClientHello against blocklists & SSL exclusions (important when CONNECT used an IP literal!).
    let preview = parse_client_hello_preview(&head_bytes);
    let effective_host = preview
        .as_ref()
        .and_then(|p| p.sni.clone())
        .unwrap_or_else(|| target_host.clone());

    if !effective_host.eq_ignore_ascii_case(VIRTUAL_LOCAL_API_HOST)
        && !effective_host.eq_ignore_ascii_case(&target_host)
        && check_target_blocked(
            &ctx,
            &effective_host,
            target_port,
            app_name.as_deref(),
            &dialer,
        )
    {
        ctx.emit_event(FilteringEvent {
            session_id,
            request_id: ctx.alloc_request_id(),
            timestamp_ms: now_ms(),
            app_name,
            process_id: None,
            remote_addr: target_host,
            remote_port: target_port,
            protocol: EventProtocol::Tls,
            domain: effective_host,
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

    if !effective_host.eq_ignore_ascii_case(VIRTUAL_LOCAL_API_HOST)
        && ctx.tls.is_excluded(&effective_host, app_name.as_deref())
    {
        if let Ok((upstream, _)) = dialer.dial(&target_host, target_port).await {
            let is_exempt = ctx
                .filters
                .is_anti_dpi_exempt(&effective_host, app_name.as_deref())
                || (!effective_host.eq_ignore_ascii_case(&target_host)
                    && ctx
                        .filters
                        .is_anti_dpi_exempt(&target_host, app_name.as_deref()));
            let mut wrapped = AntiDpiWriter::new(
                upstream,
                cfg.stealth.anti_dpi.clone(),
                Arc::new(AtomicBool::new(is_exempt)),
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
    let started = Instant::now();
    let cfg = ctx.filters.config();
    if check_target_blocked(
        &ctx,
        &target_host,
        target_port,
        app_name.as_deref(),
        &dialer,
    ) {
        return;
    }
    let Ok(head) = read_tls_client_hello_head(&mut stream).await else {
        return;
    };
    if head.is_empty() {
        return;
    }
    if head.len() >= 5 && head[0] == 0x16 && head[1] == 0x03 {
        let sni = parse_client_hello_preview(&head)
            .and_then(|p| p.sni)
            .unwrap_or_else(|| target_host.clone());
        if !sni.eq_ignore_ascii_case(VIRTUAL_LOCAL_API_HOST)
            && !sni.eq_ignore_ascii_case(&target_host)
            && check_target_blocked(&ctx, &sni, target_port, app_name.as_deref(), &dialer)
        {
            ctx.emit_event(FilteringEvent {
                session_id,
                request_id: ctx.alloc_request_id(),
                timestamp_ms: now_ms(),
                app_name,
                process_id: None,
                remote_addr: target_host,
                remote_port: target_port,
                protocol: EventProtocol::Tls,
                domain: sni,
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
        let pref = PrefixedStream::new(head, stream);
        if cfg.protection_enabled
            && cfg.https.enabled
            && ctx.tls.is_mitm_ready()
            && (sni.eq_ignore_ascii_case(VIRTUAL_LOCAL_API_HOST)
                || !ctx.tls.is_excluded(&sni, app_name.as_deref()))
        {
            run_two_leg_tls_mitm(
                session_id,
                pref,
                sni,
                target_host,
                target_port,
                ctx,
                dialer,
                app_name,
            )
            .await;
            return;
        }
        if let Ok((upstream, _)) = dialer.dial(&target_host, target_port).await {
            let is_exempt = ctx.filters.is_anti_dpi_exempt(&sni, app_name.as_deref())
                || (!sni.eq_ignore_ascii_case(&target_host)
                    && ctx
                        .filters
                        .is_anti_dpi_exempt(&target_host, app_name.as_deref()));
            let mut wrapped = AntiDpiWriter::new(
                upstream,
                cfg.stealth.anti_dpi.clone(),
                Arc::new(AtomicBool::new(is_exempt)),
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

/// Checks `$network` IP/CIDR rules + `DnsResolver::evaluate_proxy_target_with_port` (recording telemetry).
pub(super) fn check_target_blocked(
    ctx: &PipelineContext,
    host: &str,
    port: u16,
    app_name: Option<&str>,
    dialer: &OutboundDialer,
) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>()
        && ctx
            .filters
            .evaluate_network_target(ip, port, app_name)
            .is_blocked()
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

pub(super) fn build_hyper_response(imm: ImmediateHttpResponse) -> Response<ProxyBody> {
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
        .body(full_proxy_body(imm.body))
        .unwrap_or_else(|_| Response::new(full_proxy_body(Bytes::new())))
}

pub(super) fn extract_request_host_port(
    req: &Request<Incoming>,
    def_host: &str,
    def_port: u16,
) -> (String, u16) {
    if let Some(h) = req.uri().host() {
        return (h.to_ascii_lowercase(), req.uri().port_u16().unwrap_or(80));
    }
    if let Some(host_hdr) = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        && let Ok((h, p)) = crate::peel::parse_authority_host_port(host_hdr, 80)
    {
        return (h, p);
    }
    (def_host.to_owned(), def_port)
}

pub(super) fn normalize_origin_form_uri(uri: &mut Uri, host: &str, headers: &mut HeaderMap) {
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

pub(super) fn strip_proxy_hop_headers(headers: &mut HeaderMap) {
    headers.remove("proxy-connection");
    headers.remove("proxy-authorization");
}

/// Ensures `BoxedUpstreamStream` stays cleanly usable across modules.
#[allow(dead_code)]
fn _assert_upstream_stream_send(_s: &BoxedUpstreamStream) {}

pub(super) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
