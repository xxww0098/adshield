//! Plain HTTP/1.1 Keep-Alive connection reuse and core 10-stage per-request filtering handler.

use std::{
    sync::{Arc, atomic::AtomicBool},
    time::Instant,
};

use adshield_proto::{EventAction, EventProtocol, FilteringEvent, ResourceTypeFlags, ServiceConfig};
use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode, header};
use http_body_util::Full;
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
    MAX_BUFFERED_HTTP_BODY_BYTES, PipelineContext, build_hyper_response, check_target_blocked,
    collect_body_bounded, extract_request_host_port, normalize_origin_form_uri, now_ms,
    strip_proxy_hop_headers, tls_mitm::UpstreamHttpSender,
};
use crate::{
    antidpi::AntiDpiWriter,
    doh_intercept::{extract_doh_wire_query, is_doh_http_request, resolve_intercepted_doh},
    filters::{ImmediateHttpResponse, RequestFilterAction, VIRTUAL_LOCAL_API_HOST},
    peel::OutboundDialer,
};

struct CachedUpstreamConn {
    host: String,
    port: u16,
    sender: Arc<UpstreamHttpSender>,
    used_proxy: bool,
}

/// Serves a plain HTTP/1.1 Keep-Alive connection (zero-CA or Tier 3 system proxy) through the
/// full 10-stage `FilterPipeline`, reusing persistent upstream connections across requests!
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
pub(super) async fn handle_filtered_http_request(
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
