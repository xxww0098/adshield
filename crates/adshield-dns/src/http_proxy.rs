//! Mixed local HTTP / HTTPS `CONNECT` / SOCKS5 filtering proxy backed by [`DnsResolver`].
//!
//! Designed for zero-certificate desktop privacy filtering (macOS, Windows, Linux):
//! - Inspects the destination hostname (and plain HTTP URL path) against the active
//!   [`adshield_filter::FilterEngine`] without TLS MITM or root certificates.
//! - Rejects blocked ad/tracker connections immediately with `403 Forbidden` (HTTP/CONNECT)
//!   or SOCKS5 `0x02` (connection not allowed by ruleset) and streams every block/allow
//!   event into [`DnsResolver`]'s live query log.
//! - Supports transparent **upstream proxy chaining** (forwarding allowed traffic
//!   to an existing local HTTP or SOCKS5 proxy), failing closed with `502 Bad Gateway`
//!   or a SOCKS5 error if the configured upstream proxy is unavailable.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use adshield_filter::DnsRecordType;
use parking_lot::RwLock;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    task::JoinHandle,
    time::timeout,
};

use crate::{error::DnsError, resolver::DnsResolver};

/// Default preferred local port for AdShield's mixed HTTP/HTTPS/SOCKS5 system proxy.
pub const DEFAULT_SYSTEM_PROXY_PORT: u16 = 17890;

/// Maximum concurrent client connections served by [`HttpFilterProxy`].
pub const DEFAULT_MAX_PROXY_CONNECTIONS: usize = 512;

/// Maximum bytes buffered while reading an incoming HTTP request header block.
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;

/// Timeout while reading the initial client proxy handshake / request headers.
const CLIENT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout while dialing an upstream target or chained upstream proxy.
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);

/// Existing upstream proxy detected before taking over system proxy settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamProxy {
    /// Upstream HTTP / HTTPS `CONNECT` proxy (including local mixed-port listeners).
    Http { host: String, port: u16 },
    /// Upstream SOCKS5-only proxy.
    Socks5 { host: String, port: u16 },
}

impl UpstreamProxy {
    /// Human-readable `host:port` display label.
    #[must_use]
    pub fn display_addr(&self) -> String {
        match self {
            Self::Http { host, port } | Self::Socks5 { host, port } => format!("{host}:{port}"),
        }
    }

    fn route_label(&self) -> String {
        format!("Proxy → {}", self.display_addr())
    }

    fn matches_local_port(&self, local_addr: SocketAddr) -> bool {
        let (host, port) = match self {
            Self::Http { host, port } | Self::Socks5 { host, port } => (host.as_str(), *port),
        };
        port == local_addr.port() && is_loopback_host(host)
    }
}

/// Running local mixed HTTP/HTTPS/SOCKS5 ad-filtering proxy server.
#[derive(Debug)]
pub struct HttpFilterProxy {
    local_addr: SocketAddr,
    upstream: Arc<RwLock<Option<UpstreamProxy>>>,
    shutdown_tx: watch::Sender<bool>,
    handle: Option<JoinHandle<()>>,
}

impl HttpFilterProxy {
    /// Binds a local TCP listener at `bind_addr` and starts serving HTTP, HTTPS `CONNECT`,
    /// and SOCKS5 requests filtered through `resolver`.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Io`] if the TCP socket fails to bind.
    pub async fn start(
        bind_addr: SocketAddr,
        resolver: Arc<DnsResolver>,
        upstream_proxy: Option<UpstreamProxy>,
    ) -> Result<Self, DnsError> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;

        // Never allow chaining into our own listening port (prevents infinite loops).
        let sanitized_upstream = upstream_proxy.filter(|up| !up.matches_local_port(local_addr));
        tracing::debug!(
            port = local_addr.port(),
            has_upstream = sanitized_upstream.is_some(),
            "HTTP/HTTPS/SOCKS5 filter proxy started"
        );
        let upstream = Arc::new(RwLock::new(sanitized_upstream));

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let concurrency = Arc::new(Semaphore::new(DEFAULT_MAX_PROXY_CONNECTIONS));

        let loop_upstream = Arc::clone(&upstream);
        let handle = tokio::spawn(async move {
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
                    accept_res = listener.accept() => {
                        let Ok((stream, _peer)) = accept_res else {
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let res = Arc::clone(&resolver);
                        let up = Arc::clone(&loop_upstream);
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_client(stream, local_addr, res, up).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            upstream,
            shutdown_tx,
            handle: Some(handle),
        })
    }

    /// Returns the actual bound listening address (useful when binding port `0` or fallback).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Updates the optional chained upstream proxy dynamically (ignoring self-loops).
    pub fn set_upstream_proxy(&self, upstream_proxy: Option<UpstreamProxy>) {
        let sanitized = upstream_proxy.filter(|up| !up.matches_local_port(self.local_addr));
        *self.upstream.write() = sanitized;
    }

    /// Returns a thread-safe setter closure so OS proxy activation can arm upstream chaining
    /// *before* switching OS proxy settings (eliminating any race on the first request).
    pub fn upstream_setter(&self) -> Box<dyn FnOnce(Option<UpstreamProxy>) + Send> {
        let slot = Arc::clone(&self.upstream);
        let local_addr = self.local_addr;
        Box::new(move |upstream_proxy| {
            let sanitized = upstream_proxy.filter(|up| !up.matches_local_port(local_addr));
            *slot.write() = sanitized;
        })
    }

    /// Returns the currently configured chained upstream proxy, if any.
    #[must_use]
    pub fn upstream_proxy(&self) -> Option<UpstreamProxy> {
        self.upstream.read().clone()
    }

    /// Stops accepting new proxy connections and waits for the accept loop to exit.
    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.handle.take() {
            let _ = handle.await;
        }
        tracing::debug!(
            port = self.local_addr.port(),
            "HTTP/HTTPS/SOCKS5 filter proxy stopped"
        );
    }
}

impl Drop for HttpFilterProxy {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

async fn handle_client(
    client: TcpStream,
    local_addr: SocketAddr,
    resolver: Arc<DnsResolver>,
    upstream_slot: Arc<RwLock<Option<UpstreamProxy>>>,
) {
    let mut first = [0u8; 1];
    let peek_res = timeout(CLIENT_HANDSHAKE_TIMEOUT, client.peek(&mut first)).await;
    let Ok(Ok(n)) = peek_res else {
        return;
    };
    if n == 0 {
        return;
    }

    let upstream = upstream_slot.read().clone();
    if first[0] == 0x05 {
        handle_socks5(client, local_addr, resolver, upstream).await;
    } else {
        handle_http(client, local_addr, resolver, upstream).await;
    }
}

async fn handle_socks5(
    mut client: TcpStream,
    local_addr: SocketAddr,
    resolver: Arc<DnsResolver>,
    upstream: Option<UpstreamProxy>,
) {
    // 1. Greeting: VER(1) | NMETHODS(1) | METHODS(NMETHODS)
    let mut hdr = [0u8; 2];
    if timeout(CLIENT_HANDSHAKE_TIMEOUT, client.read_exact(&mut hdr))
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
        || hdr[0] != 0x05
    {
        return;
    }
    let nmethods = usize::from(hdr[1]);
    let mut methods = vec![0u8; nmethods];
    if timeout(CLIENT_HANDSHAKE_TIMEOUT, client.read_exact(&mut methods))
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
    {
        return;
    }
    if !methods.contains(&0x00) {
        let _ = client.write_all(&[0x05, 0xFF]).await;
        return;
    }
    if client.write_all(&[0x05, 0x00]).await.is_err() {
        return;
    }

    // 2. Request: VER(1) | CMD(1) | RSV(1) | ATYP(1) | DST.ADDR | DST.PORT(2)
    let mut req = [0u8; 4];
    if timeout(CLIENT_HANDSHAKE_TIMEOUT, client.read_exact(&mut req))
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
        || req[0] != 0x05
    {
        return;
    }
    if req[1] != 0x01 {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return;
    }

    let host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            if timeout(CLIENT_HANDSHAKE_TIMEOUT, client.read_exact(&mut ip))
                .await
                .ok()
                .and_then(Result::ok)
                .is_none()
            {
                return;
            }
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            if timeout(CLIENT_HANDSHAKE_TIMEOUT, client.read_exact(&mut len_buf))
                .await
                .ok()
                .and_then(Result::ok)
                .is_none()
            {
                return;
            }
            let mut dom = vec![0u8; usize::from(len_buf[0])];
            if timeout(CLIENT_HANDSHAKE_TIMEOUT, client.read_exact(&mut dom))
                .await
                .ok()
                .and_then(Result::ok)
                .is_none()
            {
                return;
            }
            let Ok(s) = String::from_utf8(dom) else {
                return;
            };
            s
        }
        0x04 => {
            let mut ip = [0u8; 16];
            if timeout(CLIENT_HANDSHAKE_TIMEOUT, client.read_exact(&mut ip))
                .await
                .ok()
                .and_then(Result::ok)
                .is_none()
            {
                return;
            }
            Ipv6Addr::from(ip).to_string()
        }
        _ => {
            let _ = client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return;
        }
    };

    let mut port_buf = [0u8; 2];
    if timeout(CLIENT_HANDSHAKE_TIMEOUT, client.read_exact(&mut port_buf))
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
    {
        return;
    }
    let port = u16::from_be_bytes(port_buf);

    if is_self_target(&host, port, local_addr) {
        let _ = client
            .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return;
    }

    let route_label = upstream
        .as_ref()
        .map_or_else(|| "System Proxy".to_owned(), UpstreamProxy::route_label);
    let verdict = resolver.evaluate_proxy_target(&host, None, DnsRecordType::A, &route_label);
    if verdict.blocked {
        let _ = client
            .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return;
    }

    let Ok(mut target) = connect_tunnel_target(&host, port, upstream.as_ref()).await else {
        let _ = client
            .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return;
    };
    let _ = target.set_nodelay(true);

    if client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .is_err()
    {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
}

async fn handle_http(
    mut client: TcpStream,
    local_addr: SocketAddr,
    resolver: Arc<DnsResolver>,
    upstream: Option<UpstreamProxy>,
) {
    let Some((header_bytes, trailing)) = read_http_header_block(&mut client).await else {
        return;
    };
    let Ok(header_str) = std::str::from_utf8(&header_bytes) else {
        let _ = write_http_error(&mut client, "400 Bad Request").await;
        return;
    };

    let mut lines = header_str.split("\r\n");
    let Some(request_line) = lines.next() else {
        return;
    };
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        let _ = write_http_error(&mut client, "400 Bad Request").await;
        return;
    };

    let headers: Vec<&str> = lines.filter(|l| !l.is_empty()).collect();
    let route_label = upstream
        .as_ref()
        .map_or_else(|| "System Proxy".to_owned(), UpstreamProxy::route_label);

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = parse_host_port(target, 443) else {
            let _ = write_http_error(&mut client, "400 Bad Request").await;
            return;
        };
        if is_self_target(&host, port, local_addr) {
            let _ = write_http_error(&mut client, "508 Loop Detected").await;
            return;
        }

        let verdict = resolver.evaluate_proxy_target(&host, None, DnsRecordType::A, &route_label);
        if verdict.blocked {
            let _ = write_http_error(&mut client, "403 Forbidden").await;
            return;
        }

        let Ok(mut remote) = connect_tunnel_target(&host, port, upstream.as_ref()).await else {
            let _ = write_http_error(&mut client, "502 Bad Gateway").await;
            return;
        };
        let _ = remote.set_nodelay(true);

        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        if !trailing.is_empty() && remote.write_all(&trailing).await.is_err() {
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
        return;
    }

    // Plain HTTP proxy request (e.g. `GET http://example.com/path HTTP/1.1`).
    let host_header = headers.iter().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim().eq_ignore_ascii_case("host").then_some(v.trim())
    });

    let Some((host, port, origin_path, full_url)) = parse_http_target(target, host_header) else {
        let _ = write_http_error(&mut client, "400 Bad Request").await;
        return;
    };
    if is_self_target(&host, port, local_addr) {
        let _ = write_http_error(&mut client, "508 Loop Detected").await;
        return;
    }

    let verdict =
        resolver.evaluate_proxy_target(&host, Some(&full_url), DnsRecordType::A, &route_label);
    if verdict.blocked {
        let _ = write_http_error(&mut client, "403 Forbidden").await;
        return;
    }

    // Chain through the configured upstream proxy (fail-closed: never silently bypass an
    // unreachable upstream proxy by falling back to direct TCP).
    match upstream.as_ref() {
        Some(UpstreamProxy::Http {
            host: up_host,
            port: up_port,
        }) => {
            let Ok(Ok(mut remote)) = timeout(
                UPSTREAM_CONNECT_TIMEOUT,
                TcpStream::connect((up_host.as_str(), *up_port)),
            )
            .await
            else {
                let _ = write_http_error(&mut client, "502 Bad Gateway").await;
                return;
            };
            let _ = remote.set_nodelay(true);
            let rewritten = rebuild_http_request(method, &full_url, version, &headers, true);
            if remote.write_all(rewritten.as_bytes()).await.is_err() {
                let _ = write_http_error(&mut client, "502 Bad Gateway").await;
                return;
            }
            if !trailing.is_empty() && remote.write_all(&trailing).await.is_err() {
                let _ = write_http_error(&mut client, "502 Bad Gateway").await;
                return;
            }
            let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
            return;
        }
        Some(UpstreamProxy::Socks5 {
            host: up_host,
            port: up_port,
        }) => {
            let Ok(mut remote) = connect_via_socks5(up_host, *up_port, &host, port).await else {
                let _ = write_http_error(&mut client, "502 Bad Gateway").await;
                return;
            };
            let _ = remote.set_nodelay(true);
            let rewritten = rebuild_http_request(method, &origin_path, version, &headers, false);
            if remote.write_all(rewritten.as_bytes()).await.is_err() {
                return;
            }
            if !trailing.is_empty() && remote.write_all(&trailing).await.is_err() {
                return;
            }
            let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
            return;
        }
        None => {}
    }

    // Direct plain HTTP forwarding (only when no chained upstream proxy is configured).
    let mut remote = match timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        _ => {
            let _ = write_http_error(&mut client, "502 Bad Gateway").await;
            return;
        }
    };
    let _ = remote.set_nodelay(true);

    let rewritten = rebuild_http_request(method, &origin_path, version, &headers, false);
    if remote.write_all(rewritten.as_bytes()).await.is_err() {
        return;
    }
    if !trailing.is_empty() && remote.write_all(&trailing).await.is_err() {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
}

/// Connects to `(host, port)`, chaining strictly through `upstream` when configured (fail-closed:
/// returns an error rather than falling back to direct TCP if the chained proxy fails).
async fn connect_tunnel_target(
    host: &str,
    port: u16,
    upstream: Option<&UpstreamProxy>,
) -> std::io::Result<TcpStream> {
    if let Some(up) = upstream {
        return match up {
            UpstreamProxy::Http {
                host: up_host,
                port: up_port,
            } => connect_via_http_proxy(up_host, *up_port, host, port).await,
            UpstreamProxy::Socks5 {
                host: up_host,
                port: up_port,
            } => connect_via_socks5(up_host, *up_port, host, port).await,
        };
    }

    match timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect((host, port))).await {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "direct connect timed out",
        )),
    }
}

async fn connect_via_http_proxy(
    proxy_host: &str,
    proxy_port: u16,
    target_host: &str,
    target_port: u16,
) -> std::io::Result<TcpStream> {
    let mut stream = timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        TcpStream::connect((proxy_host, proxy_port)),
    )
    .await
    .map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "upstream proxy connect timeout",
        )
    })??;
    let _ = stream.set_nodelay(true);

    let authority = if target_host.contains(':') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let connect_req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        stream.write_all(connect_req.as_bytes()),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream write timeout"))??;

    // Read upstream CONNECT status header block.
    let mut resp = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = timeout(UPSTREAM_CONNECT_TIMEOUT, stream.read(&mut byte))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream read timeout")
            })??;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "upstream proxy closed during CONNECT",
            ));
        }
        resp.push(byte[0]);
        if resp.len() >= 4 && &resp[resp.len() - 4..] == b"\r\n\r\n" {
            break;
        }
        if resp.len() > 8192 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "upstream proxy response header too large",
            ));
        }
    }

    let status_line = std::str::from_utf8(&resp)
        .ok()
        .and_then(|s| s.split("\r\n").next())
        .unwrap_or("");
    let status_ok = status_line
        .split_whitespace()
        .nth(1)
        .is_some_and(|code| code.starts_with('2'));
    if !status_ok {
        return Err(std::io::Error::other(format!(
            "upstream proxy rejected CONNECT: {status_line}"
        )));
    }
    Ok(stream)
}

async fn connect_via_socks5(
    proxy_host: &str,
    proxy_port: u16,
    target_host: &str,
    target_port: u16,
) -> std::io::Result<TcpStream> {
    let mut stream = timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        TcpStream::connect((proxy_host, proxy_port)),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream SOCKS5 timeout"))??;
    let _ = stream.set_nodelay(true);

    // Greeting: SOCKS5, 1 method: No Auth
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut choice = [0u8; 2];
    timeout(UPSTREAM_CONNECT_TIMEOUT, stream.read_exact(&mut choice))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream SOCKS5 handshake")
        })??;
    if choice != [0x05, 0x00] {
        return Err(std::io::Error::other("upstream SOCKS5 rejected no-auth"));
    }

    let mut req = Vec::with_capacity(6 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(ip) = target_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let bytes = target_host.as_bytes();
        let Ok(len) = u8::try_from(bytes.len()) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "target domain exceeds SOCKS5 limit",
            ));
        };
        req.push(0x03);
        req.push(len);
        req.extend_from_slice(bytes);
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await?;

    let mut rep = [0u8; 4];
    timeout(UPSTREAM_CONNECT_TIMEOUT, stream.read_exact(&mut rep))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream SOCKS5 reply")
        })??;
    if rep[0] != 0x05 || rep[1] != 0x00 {
        return Err(std::io::Error::other("upstream SOCKS5 CONNECT failed"));
    }
    let skip_len = match rep[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            usize::from(l[0]) + 2
        }
        _ => return Err(std::io::Error::other("invalid upstream SOCKS5 ATYP")),
    };
    let mut discard = vec![0u8; skip_len];
    stream.read_exact(&mut discard).await?;
    Ok(stream)
}

async fn read_http_header_block(stream: &mut TcpStream) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let n = timeout(CLIENT_HANDSHAKE_TIMEOUT, stream.read(&mut chunk))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&buf) {
            let header = buf[..pos].to_vec();
            let trailing = buf[pos + 4..].to_vec();
            return Some((header, trailing));
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            return None;
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn write_http_error(stream: &mut TcpStream, status: &str) -> std::io::Result<()> {
    let reply = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    stream.write_all(reply.as_bytes()).await
}

fn rebuild_http_request(
    method: &str,
    target: &str,
    version: &str,
    headers: &[&str],
    via_http_proxy: bool,
) -> String {
    let mut out = format!("{method} {target} {version}\r\n");
    for line in headers {
        let Some((name, _)) = line.split_once(':') else {
            continue;
        };
        let key = name.trim();
        if key.eq_ignore_ascii_case("proxy-connection")
            || key.eq_ignore_ascii_case("connection")
            || (!via_http_proxy && key.eq_ignore_ascii_case("proxy-authorization"))
        {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    if via_http_proxy {
        out.push_str("Proxy-Connection: close\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
    out
}

fn parse_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else if after.is_empty() {
            default_port
        } else {
            return None;
        };
        return Some((host.to_owned(), port));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
    {
        let port = port_str.parse::<u16>().ok()?;
        return (!host.is_empty()).then(|| (host.to_owned(), port));
    }
    Some((trimmed.to_owned(), default_port))
}

fn parse_http_target(
    target: &str,
    host_header: Option<&str>,
) -> Option<(String, u16, String, String)> {
    if let Some(after_scheme) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("HTTP://"))
    {
        let (authority, path) = match after_scheme.find('/') {
            Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
            None => (after_scheme, "/"),
        };
        let (host, port) = parse_host_port(authority, 80)?;
        return Some((host, port, path.to_owned(), target.to_owned()));
    }

    let authority = host_header?;
    let (host, port) = parse_host_port(authority, 80)?;
    let path = if target.starts_with('/') {
        target.to_owned()
    } else {
        format!("/{target}")
    };
    let full_url = format!("http://{authority}{path}");
    Some((host, port, path, full_url))
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_matches(|c| c == '[' || c == ']');
    h.eq_ignore_ascii_case("localhost") || h.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn is_self_target(host: &str, port: u16, local_addr: SocketAddr) -> bool {
    port == local_addr.port() && is_loopback_host(host)
}

#[cfg(test)]
mod tests {
    use adshield_filter::FilterEngineBuilder;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::resolver::ResolverConfig;

    fn test_resolver() -> Arc<DnsResolver> {
        let mut builder = FilterEngineBuilder::new();
        builder.add_subscription_list(
            "test-trackers",
            "||tracker.example.test^\n\
             ||content.example.test/api/telemetry/\n\
             @@||content.example.test/api/content/\n",
        );
        let engine = builder.build().expect("compile test engine");
        Arc::new(DnsResolver::with_default_upstream(
            Arc::new(engine),
            ResolverConfig::default(),
        ))
    }

    #[tokio::test]
    async fn blocks_tracker_connect_and_allows_clean_connect_and_socks5() {
        let resolver = test_resolver();

        // Start a mock upstream HTTP proxy that accepts CONNECT and echoes `"CHAINED_OK:<authority>"`.
        let mock_upstream = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("bind mock upstream");
        let upstream_addr = mock_upstream.local_addr().expect("mock addr");
        let upstream_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_clone = Arc::clone(&upstream_hits);

        let upstream_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = mock_upstream.accept().await {
                let hits = Arc::clone(&hits_clone);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let Ok(n) = s.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let target = req
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("unknown")
                        .to_owned();
                    hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if req.starts_with("CONNECT ") {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await;
                        let mut payload = [0u8; 64];
                        if let Ok(m) = s.read(&mut payload).await
                            && m > 0
                        {
                            let _ = s.write_all(format!("CHAINED_OK:{target}").as_bytes()).await;
                        }
                    } else {
                        let body = format!("HTTP_CHAINED:{target}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let proxy = HttpFilterProxy::start(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            Arc::clone(&resolver),
            Some(UpstreamProxy::Http {
                host: "127.0.0.1".to_owned(),
                port: upstream_addr.port(),
            }),
        )
        .await
        .expect("start filter proxy");

        // 1. Blocked HTTPS CONNECT -> returns 403 Forbidden WITHOUT hitting upstream proxy!
        let mut c1 = TcpStream::connect(proxy.local_addr())
            .await
            .expect("connect proxy");
        c1.write_all(
            b"CONNECT tracker.example.test:443 HTTP/1.1\r\nHost: tracker.example.test:443\r\n\r\n",
        )
        .await
        .expect("write");
        let mut r1 = Vec::new();
        c1.read_to_end(&mut r1).await.expect("read");
        assert!(String::from_utf8_lossy(&r1).starts_with("HTTP/1.1 403 Forbidden"));
        assert_eq!(upstream_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

        // 2. Allowed HTTPS CONNECT -> chains seamlessly through mock upstream proxy!
        let mut c2 = TcpStream::connect(proxy.local_addr())
            .await
            .expect("connect proxy");
        c2.write_all(
            b"CONNECT clean.example.test:443 HTTP/1.1\r\nHost: clean.example.test:443\r\n\r\n",
        )
        .await
        .expect("write");
        let mut hdr_buf = [0u8; 64];
        let n = c2.read(&mut hdr_buf).await.expect("read 200");
        assert!(String::from_utf8_lossy(&hdr_buf[..n]).starts_with("HTTP/1.1 200"));
        c2.write_all(b"PING").await.expect("write tunnel");
        let mut body = [0u8; 64];
        let m = c2.read(&mut body).await.expect("read tunnel");
        assert_eq!(
            String::from_utf8_lossy(&body[..m]),
            "CHAINED_OK:clean.example.test:443"
        );
        assert_eq!(upstream_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        // 3. Plain HTTP shared-host URL path rule: telemetry path blocked, content API path chained!
        let mut c3 = TcpStream::connect(proxy.local_addr())
            .await
            .expect("connect proxy");
        c3.write_all(
            b"GET http://content.example.test/api/telemetry/v1/ping HTTP/1.1\r\nHost: content.example.test\r\n\r\n",
        )
        .await
        .expect("write");
        let mut r3 = Vec::new();
        c3.read_to_end(&mut r3).await.expect("read");
        assert!(String::from_utf8_lossy(&r3).starts_with("HTTP/1.1 403 Forbidden"));

        let mut c4 = TcpStream::connect(proxy.local_addr())
            .await
            .expect("connect proxy");
        c4.write_all(
            b"GET http://content.example.test/api/content/detail HTTP/1.1\r\nHost: content.example.test\r\n\r\n",
        )
        .await
        .expect("write");
        let mut r4 = Vec::new();
        c4.read_to_end(&mut r4).await.expect("read");
        assert!(
            String::from_utf8_lossy(&r4)
                .contains("HTTP_CHAINED:http://content.example.test/api/content/detail")
        );

        // 4. SOCKS5 blocked domain -> returns 0x02 (not allowed by ruleset) without hitting upstream!
        let mut c5 = TcpStream::connect(proxy.local_addr())
            .await
            .expect("connect proxy");
        c5.write_all(&[0x05, 0x01, 0x00]).await.expect("greet");
        let mut g = [0u8; 2];
        c5.read_exact(&mut g).await.expect("greet reply");
        assert_eq!(g, [0x05, 0x00]);
        let dom = b"tracker.example.test";
        let mut sreq = vec![0x05, 0x01, 0x00, 0x03, dom.len() as u8];
        sreq.extend_from_slice(dom);
        sreq.extend_from_slice(&443u16.to_be_bytes());
        c5.write_all(&sreq).await.expect("socks req");
        let mut srep = [0u8; 10];
        c5.read_exact(&mut srep).await.expect("socks rep");
        assert_eq!(srep[1], 0x02);

        // 5. Verify live QueryLogStore captured blocked & allowed traffic with real counts!
        let stats = resolver.traffic_stats();
        assert_eq!(stats.blocked_queries, 3);
        assert_eq!(stats.allowed_queries, 2);

        proxy.stop().await;
        upstream_task.abort();
    }

    #[tokio::test]
    async fn fails_closed_when_chained_upstream_proxy_is_unreachable() {
        let resolver = test_resolver();

        // Bind a live local target server that MUST NEVER be contacted directly when
        // a chained upstream proxy is configured and unreachable.
        let direct_target = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("bind direct target");
        let direct_target_addr = direct_target.local_addr().expect("target addr");
        let direct_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let direct_hits_srv = Arc::clone(&direct_hits);
        let target_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = direct_target.accept().await {
                direct_hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nLEAKED")
                    .await;
            }
        });

        // Allocate a guaranteed-closed port for the dead chained upstream proxy.
        let closed = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("bind temp");
        let dead_upstream_port = closed.local_addr().unwrap().port();
        drop(closed);

        let proxy = HttpFilterProxy::start(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            Arc::clone(&resolver),
            Some(UpstreamProxy::Http {
                host: "127.0.0.1".to_owned(),
                port: dead_upstream_port,
            }),
        )
        .await
        .expect("start proxy with dead upstream");

        // 1. Plain HTTP MUST return 502 Bad Gateway and NEVER bypass to direct target!
        let mut c_http = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req = format!(
            "GET http://127.0.0.1:{}/secret HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            direct_target_addr.port(),
            direct_target_addr.port()
        );
        c_http.write_all(req.as_bytes()).await.unwrap();
        let mut r_http = Vec::new();
        c_http.read_to_end(&mut r_http).await.unwrap();
        assert!(
            String::from_utf8_lossy(&r_http).starts_with("HTTP/1.1 502 Bad Gateway"),
            "expected 502 Bad Gateway on dead HTTP upstream, got: {}",
            String::from_utf8_lossy(&r_http)
        );

        // 2. HTTPS CONNECT MUST return 502 Bad Gateway and NEVER bypass to direct target!
        let mut c_conn = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let conn_req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            direct_target_addr.port(),
            direct_target_addr.port()
        );
        c_conn.write_all(conn_req.as_bytes()).await.unwrap();
        let mut r_conn = Vec::new();
        c_conn.read_to_end(&mut r_conn).await.unwrap();
        assert!(
            String::from_utf8_lossy(&r_conn).starts_with("HTTP/1.1 502 Bad Gateway"),
            "expected 502 Bad Gateway on dead CONNECT upstream, got: {}",
            String::from_utf8_lossy(&r_conn)
        );

        // 3. SOCKS5 MUST return error reply (0x04) and NEVER bypass to direct target!
        let mut c_socks = TcpStream::connect(proxy.local_addr()).await.unwrap();
        c_socks.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g = [0u8; 2];
        c_socks.read_exact(&mut g).await.unwrap();
        assert_eq!(g, [0x05, 0x00]);
        let mut sreq = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        sreq.extend_from_slice(&direct_target_addr.port().to_be_bytes());
        c_socks.write_all(&sreq).await.unwrap();
        let mut srep = [0u8; 10];
        c_socks.read_exact(&mut srep).await.unwrap();
        assert_eq!(
            srep[1], 0x04,
            "expected SOCKS5 error reply when upstream is down"
        );

        // 4. Same fail-closed behavior for dead SOCKS5 upstream proxy on plain HTTP.
        proxy.set_upstream_proxy(Some(UpstreamProxy::Socks5 {
            host: "127.0.0.1".to_owned(),
            port: dead_upstream_port,
        }));
        let mut c_http_s5 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        c_http_s5.write_all(req.as_bytes()).await.unwrap();
        let mut r_http_s5 = Vec::new();
        c_http_s5.read_to_end(&mut r_http_s5).await.unwrap();
        assert!(
            String::from_utf8_lossy(&r_http_s5).starts_with("HTTP/1.1 502 Bad Gateway"),
            "expected 502 Bad Gateway on dead SOCKS5 upstream"
        );

        assert_eq!(
            direct_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "fail-closed proxy must NEVER connect directly to target when chained upstream fails"
        );

        proxy.stop().await;
        target_task.abort();
    }
}
