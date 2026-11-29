//! Plain HTTP/1.1 Keep-Alive connection reuse (with dead-socket eviction & single safe retry)
//! and core 10-stage per-request filtering handler with zero-truncation response streaming.

use std::{
    sync::{Arc, atomic::AtomicBool},
    time::Instant,
};

use adshield_proto::{
    EventAction, EventProtocol, FilteringEvent, ResourceTypeFlags, ServiceConfig,
};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, Version, header};
use http_body_util::BodyExt;
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto as hyper_auto,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Mutex as AsyncMutex,
};

use super::{
    CollectedBody, MAX_BUFFERED_HTTP_BODY_BYTES, PipelineContext, ProxyBody,
    build_hyper_response, check_target_blocked, collect_body_or_stream,
    extract_request_host_port, full_proxy_body, normalize_origin_form_uri, now_ms,
    strip_proxy_hop_headers, tls_mitm::UpstreamHttpSender,
};
use crate::{
    ProxyError,
    antidpi::AntiDpiWriter,
    doh_intercept::{extract_doh_wire_query, is_doh_http_request, resolve_intercepted_doh},
    filters::{ImmediateHttpResponse, RequestFilterAction, VIRTUAL_LOCAL_API_HOST},
    peel::OutboundDialer,
};

pub(super) struct CachedUpstreamConn {
    host: String,
    port: u16,
    sender: Arc<UpstreamHttpSender>,
    used_proxy: bool,
}

/// Upstream HTTP transport mode passed into [`handle_filtered_http_request`].
pub(super) enum UpstreamTransport {
    /// Local-only virtual endpoint (e.g. `local.adshield.internal`).
    None,
    /// Fixed persistent upstream connection (used inside a two-leg TLS MITM session).
    Fixed(Arc<UpstreamHttpSender>),
    /// Plain HTTP/1.1 Keep-Alive cached upstream connection with dead-socket eviction and
    /// single fresh-dial retry.
    PlainHttpCached {
        cached_up: Arc<AsyncMutex<Option<CachedUpstreamConn>>>,
        dialer: OutboundDialer,
    },
}

/// Serves a plain HTTP/1.1 Keep-Alive connection (zero-CA or Tier 3 system proxy) through the
/// full 10-stage `FilterPipeline`, reusing persistent upstream connections across requests
/// while automatically evicting dead/closed upstream sockets.
pub(super) async fn serve_plain_http_connection<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    session_id: u64,
    client_stream: S,
    default_host: String,
    default_port: u16,
    ctx: Arc<PipelineContext>,
    dialer: OutboundDialer,
    app_name: Option<String>,
) {
    let io = TokioIo::new(client_stream);
    let cached_up: Arc<AsyncMutex<Option<CachedUpstreamConn>>> = Arc::new(AsyncMutex::new(None));

    let service = service_fn(move |req: Request<Incoming>| {
        let ctx = Arc::clone(&ctx);
        let def_host = default_host.clone();
        let dialer = dialer.clone();
        let app = app_name.clone();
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
                    UpstreamTransport::None,
                    ctx,
                    app,
                    Arc::new(AtomicBool::new(true)),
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

            let req_exempt = Arc::new(AtomicBool::new(
                ctx.filters.is_anti_dpi_exempt(&req_host, app.as_deref()),
            ));
            let uses_proxy = dialer.uses_outbound_proxy();

            handle_filtered_http_request(
                session_id,
                "http",
                req_host,
                req_port,
                EventProtocol::Http1,
                uses_proxy,
                req,
                UpstreamTransport::PlainHttpCached { cached_up, dialer },
                ctx,
                app,
                req_exempt,
            )
            .await
        }
    });

    let builder = hyper_auto::Builder::new(TokioExecutor::new());
    let _ = builder.serve_connection(io, service).await;
}

/// Core per-request handler shared across HTTP/1.1 Keep-Alive, HTTP/2, and LocalAPI.
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_filtered_http_request(
    session_id: u64,
    scheme: &str,
    host: String,
    target_port: u16,
    protocol: EventProtocol,
    used_proxy_hint: bool,
    req: Request<Incoming>,
    upstream_transport: UpstreamTransport,
    ctx: Arc<PipelineContext>,
    app_name: Option<String>,
    anti_dpi_exempt: Arc<AtomicBool>,
) -> Result<Response<ProxyBody>, hyper::Error> {
    let started = Instant::now();
    let request_id = ctx.alloc_request_id();
    let cfg: ServiceConfig = ctx.filters.config();

    let (mut parts, incoming_body) = req.into_parts();
    let req_method = parts.method.clone();
    normalize_origin_form_uri(&mut parts.uri, &host, &mut parts.headers);
    strip_proxy_hop_headers(&mut parts.headers);

    let declared_req_len = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());

    let (req_body_bytes, req_stream_body, bytes_sent) =
        match collect_body_or_stream(incoming_body, MAX_BUFFERED_HTTP_BODY_BYTES).await {
            CollectedBody::Complete(buf) => {
                let len = buf.len() as u64;
                (Some(Bytes::from(buf)), None, len)
            }
            CollectedBody::Stream(stream) => (None, Some(stream), declared_req_len.unwrap_or(0)),
        };

    // 1. In-process RFC 8484 DoH Interception (`DohInterceptUnit`)
    if cfg.protection_enabled
        && cfg.dns.enabled
        && cfg.dns.filter_browser_doh
        && let Some(ref body_bytes) = req_body_bytes
        && is_doh_http_request(&parts.method, &parts.uri, &parts.headers)
        && let Some(doh_query) =
            extract_doh_wire_query(&parts.method, &parts.uri, &parts.headers, body_bytes)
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
    let local_api_slice: &[u8] = req_body_bytes.as_deref().unwrap_or(&[]);
    let action = ctx.filters.process_request(
        scheme,
        &host,
        &parts.method,
        &mut parts.uri,
        &mut parts.headers,
        local_api_slice,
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
                    &req_method,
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

    if parts.headers.get(header::HOST).is_none()
        && let Ok(hv) = HeaderValue::from_str(&host)
    {
        parts.headers.insert(header::HOST, hv);
    }

    // 3. Forward modified request upstream (evicting & retrying once on dead Keep-Alive sockets)
    let (up_resp, used_proxy) = match send_upstream_request(
        upstream_transport,
        &host,
        target_port,
        used_proxy_hint,
        &parts.method,
        &parts.uri,
        parts.version,
        &parts.headers,
        req_body_bytes,
        req_stream_body,
        &cfg,
        &anti_dpi_exempt,
    )
    .await
    {
        Ok(pair) => pair,
        Err(UpstreamFailure::Blocked) => {
            return Ok(build_hyper_response(ImmediateHttpResponse {
                status: StatusCode::FORBIDDEN,
                content_type: "text/plain; charset=utf-8".to_owned(),
                body: b"Blocked by AdShield".to_vec(),
                extra_headers: vec![("X-AdShield-Blocked".to_owned(), "dns".to_owned())],
            }));
        }
        Err(UpstreamFailure::BadGateway(msg)) => {
            return Ok(build_hyper_response(ImmediateHttpResponse {
                status: StatusCode::BAD_GATEWAY,
                content_type: "text/plain; charset=utf-8".to_owned(),
                body: msg.into_bytes(),
                extra_headers: Vec::new(),
            }));
        }
    };

    let (mut resp_parts, resp_incoming) = up_resp.into_parts();

    // 4. Response-side header filtering (`#7`, `$csp`/`$cookie`) + streaming decision!
    let plan = ctx
        .filters
        .process_response_headers(&state, &mut resp_parts.headers);
    let skip_body_rewrite = !plan.needs_body_rewrite
        || req_method == Method::HEAD
        || resp_parts.status == StatusCode::NO_CONTENT
        || resp_parts.status == StatusCode::NOT_MODIFIED
        || resp_parts.status.is_informational();

    let declared_resp_len = resp_parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok());

    let (out_body, resp_bytes, resp_modified) = if skip_body_rewrite {
        // Stream binary, unrewritten, or declared >16 MiB responses directly with ZERO buffering!
        (
            resp_incoming.boxed(),
            declared_resp_len.unwrap_or(0),
            plan.headers_modified,
        )
    } else {
        match collect_body_or_stream(resp_incoming, MAX_BUFFERED_HTTP_BODY_BYTES).await {
            CollectedBody::Complete(raw_resp_body) => {
                let resp_res = ctx.filters.process_response_body(
                    &state,
                    &plan,
                    &mut resp_parts.headers,
                    raw_resp_body,
                );
                let len = resp_res.body.len();
                (full_proxy_body(resp_res.body), len, resp_res.modified)
            }
            CollectedBody::Stream(stream_body) => {
                // Chunked response exceeded 16 MiB during collection: replay prefix + remaining
                // stream untouched so we NEVER truncate or desynchronize `Content-Length`!
                (
                    stream_body,
                    declared_resp_len.unwrap_or(0),
                    plan.headers_modified,
                )
            }
        }
    };

    if cfg.diagnostics.har_recording_enabled {
        ctx.filters.har().record_entry(
            &req_method,
            &state.full_url,
            resp_parts.status,
            started.elapsed().as_secs_f64() * 1000.0,
            resp_bytes,
        );
    }

    let event_action = if state.modified_request || resp_modified {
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
        bytes_received: resp_bytes as u64,
    });

    Ok(Response::from_parts(resp_parts, out_body))
}

enum UpstreamFailure {
    Blocked,
    BadGateway(String),
}

#[allow(clippy::too_many_arguments)]
async fn send_upstream_request(
    transport: UpstreamTransport,
    host: &str,
    port: u16,
    used_proxy_hint: bool,
    method: &Method,
    uri: &Uri,
    version: Version,
    headers: &HeaderMap,
    req_body_bytes: Option<Bytes>,
    mut req_stream_body: Option<ProxyBody>,
    cfg: &ServiceConfig,
    anti_dpi_exempt: &Arc<AtomicBool>,
) -> Result<(Response<Incoming>, bool), UpstreamFailure> {
    match transport {
        UpstreamTransport::None => Err(UpstreamFailure::BadGateway("No upstream transport".into())),
        UpstreamTransport::Fixed(sender) => {
            let body = req_stream_body
                .take()
                .unwrap_or_else(|| full_proxy_body(req_body_bytes.unwrap_or_default()));
            let up_req = build_request_from_meta(method, uri, version, headers, body);
            match sender.send_request_checked(up_req).await {
                Ok(resp) => Ok((resp, used_proxy_hint)),
                Err((err, _)) => {
                    tracing::debug!(host = %host, error = %err, "Upstream HTTP send_request failed");
                    Err(UpstreamFailure::BadGateway("Upstream request failed".into()))
                }
            }
        }
        UpstreamTransport::PlainHttpCached { cached_up, dialer } => {
            // 1. Check cached Keep-Alive sender for the same host:port, evicting if closed/mismatched.
            let cached_sender = {
                let mut guard = cached_up.lock().await;
                if let Some(ref c) = *guard {
                    if c.host.eq_ignore_ascii_case(host) && c.port == port {
                        if c.sender.is_closed().await {
                            *guard = None;
                            None
                        } else {
                            Some((Arc::clone(&c.sender), c.used_proxy))
                        }
                    } else {
                        *guard = None;
                        None
                    }
                } else {
                    None
                }
            };

            // 2. Try cached sender first; on ANY error evict immediately and retry once if safe!
            if let Some((sender, used_p)) = cached_sender {
                let can_replay_body = req_stream_body.is_none();
                let first_body = req_stream_body
                    .take()
                    .unwrap_or_else(|| full_proxy_body(req_body_bytes.clone().unwrap_or_default()));
                let up_req = build_request_from_meta(method, uri, version, headers, first_body);
                match sender.send_request_checked(up_req).await {
                    Ok(resp) => {
                        if response_requests_close(resp.version(), resp.headers()) {
                            evict_cached_if_same(&cached_up, &sender).await;
                        }
                        return Ok((resp, used_p));
                    }
                    Err((err, failed_before_send)) => {
                        tracing::debug!(
                            host = %host,
                            port,
                            failed_before_send,
                            error = %err,
                            "Cached upstream Keep-Alive connection failed; evicting"
                        );
                        evict_cached_if_same(&cached_up, &sender).await;
                        if !(can_replay_body
                            && (failed_before_send || is_idempotent_method(method)))
                        {
                            return Err(UpstreamFailure::BadGateway(
                                "Upstream request failed".into(),
                            ));
                        }
                        // Fall through to single fresh dial + retry!
                    }
                }
            }

            // 3. Fresh upstream dial + HTTP/1.1 handshake + send (evicting if send fails).
            let (raw_up, used_p) = match dialer.dial(host, port).await {
                Ok(pair) => pair,
                Err(ProxyError::Blocked(_)) => return Err(UpstreamFailure::Blocked),
                Err(_) => return Err(UpstreamFailure::BadGateway("Bad Gateway".into())),
            };
            let wrapped = AntiDpiWriter::new(
                raw_up,
                cfg.stealth.anti_dpi.clone(),
                Arc::clone(anti_dpi_exempt),
            );
            let sender = match UpstreamHttpSender::connect(wrapped, false).await {
                Ok(s) => Arc::new(s),
                Err(_) => {
                    return Err(UpstreamFailure::BadGateway(
                        "Upstream HTTP handshake failed".into(),
                    ));
                }
            };

            *cached_up.lock().await = Some(CachedUpstreamConn {
                host: host.to_owned(),
                port,
                sender: Arc::clone(&sender),
                used_proxy: used_p,
            });

            let body = req_stream_body
                .take()
                .unwrap_or_else(|| full_proxy_body(req_body_bytes.unwrap_or_default()));
            let up_req = build_request_from_meta(method, uri, version, headers, body);
            match sender.send_request_checked(up_req).await {
                Ok(resp) => {
                    if response_requests_close(resp.version(), resp.headers()) {
                        evict_cached_if_same(&cached_up, &sender).await;
                    }
                    Ok((resp, used_p))
                }
                Err((err, _)) => {
                    tracing::debug!(host = %host, error = %err, "Fresh upstream HTTP send_request failed");
                    evict_cached_if_same(&cached_up, &sender).await;
                    Err(UpstreamFailure::BadGateway(
                        "Upstream request failed".into(),
                    ))
                }
            }
        }
    }
}

fn build_request_from_meta(
    method: &Method,
    uri: &Uri,
    version: Version,
    headers: &HeaderMap,
    body: ProxyBody,
) -> Request<ProxyBody> {
    let mut req = Request::new(body);
    *req.method_mut() = method.clone();
    *req.uri_mut() = uri.clone();
    *req.version_mut() = version;
    *req.headers_mut() = headers.clone();
    req
}

async fn evict_cached_if_same(
    cached_up: &AsyncMutex<Option<CachedUpstreamConn>>,
    failed: &Arc<UpstreamHttpSender>,
) {
    let mut guard = cached_up.lock().await;
    if let Some(ref c) = *guard
        && Arc::ptr_eq(&c.sender, failed)
    {
        *guard = None;
    }
}

fn is_idempotent_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET
            | Method::HEAD
            | Method::OPTIONS
            | Method::PUT
            | Method::DELETE
            | Method::TRACE
    )
}

fn response_requests_close(version: Version, headers: &HeaderMap) -> bool {
    let has_close = headers.get_all(header::CONNECTION).iter().any(|v| {
        v.to_str().is_ok_and(|s| {
            s.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
        })
    });
    if has_close {
        return true;
    }
    if version == Version::HTTP_10 {
        let has_keep_alive = headers.get_all(header::CONNECTION).iter().any(|v| {
            v.to_str().is_ok_and(|s| {
                s.split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("keep-alive"))
            })
        });
        return !has_keep_alive;
    }
    false
}
