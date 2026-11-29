//! `ProxyPeelStage` (inbound proxy handshake peeling for HTTP CONNECT / absolute-URI HTTP /
//! SOCKS5 / direct transparent flows) and `OutboundDialer` (direct TCP with keepalive + SSRF
//! guard, HTTP/HTTPS CONNECT proxy, SOCKS4/4a, SOCKS5 with RFC 1929 auth).
//!
//! Solves seamless coexistence with FlClash / ClashX / Surge / corporate proxies in both
//! Tier 1 (`NEAppProxyTCPFlow` transparent capture) and Tier 3 (local system proxy chaining).

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use adshield_dns::{DnsResolver, QueryOutcome, build_query_packet};
use adshield_filter::DnsRecordType;
use adshield_proto::{
    OutboundProxyConfig, OutboundProxyKind, TcpKeepaliveConfig, is_loopback_host,
    is_private_or_link_local, parse_authority_host_port as proto_parse_authority,
};
use base64::Engine as _;
use socket2::{SockRef, TcpKeepalive};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpStream, lookup_host},
    time::timeout,
};
use tokio_rustls::TlsConnector;

use crate::ProxyError;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DIAL_TIMEOUT: Duration = Duration::from_secs(12);
const MAX_CONNECT_HEADER_BYTES: usize = 32 * 1024;

/// A stream wrapper that prepends already-peeked/read bytes before delegating reads to `S`.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    /// Prepends `prefix` bytes to `inner`.
    #[must_use]
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }

    /// Returns a reference to the inner stream.
    #[must_use]
    pub const fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Consumes the wrapper and returns `(remaining_prefix, inner)`.
    #[must_use]
    pub fn into_parts(self) -> (Vec<u8>, S) {
        (self.prefix[self.pos..].to_vec(), self.inner)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Kind of inbound client proxy protocol peeled by [`peel_inbound_stream`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundProxyKind {
    HttpConnect,
    HttpAbsoluteUri,
    Socks5,
    Direct,
}

/// Result of peeling an incoming client stream (either from Tier 3 listener or Tier 1 NE flow).
pub enum PeeledConnection<S> {
    /// A `CONNECT` or `SOCKS5` tunnel whose inner bytes (TLS ClientHello, plain HTTP, or raw TCP)
    /// have not yet been acknowledged to the client. Caller MUST verify filtering policy first,
    /// then call `ack_tunnel_established` or `reject_tunnel`.
    Tunnel {
        stream: PrefixedStream<S>,
        target_host: String,
        target_port: u16,
        kind: InboundProxyKind,
    },
    /// A plain HTTP request stream (absolute-URI proxy request or origin-form direct HTTP).
    PlainHttp {
        stream: PrefixedStream<S>,
        target_host: String,
        target_port: u16,
        kind: InboundProxyKind,
    },
    /// Transparent direct stream (non-proxy TLS / raw TCP from `NEAppProxyTCPFlow`).
    Direct {
        stream: PrefixedStream<S>,
        target_host: String,
        target_port: u16,
    },
}

/// Peels an incoming proxy handshake (HTTP `CONNECT`, HTTP absolute-URI, or SOCKS5 `0x05`)
/// from any generic `AsyncRead + AsyncWrite + Unpin` stream, or falls back to `Direct` when
/// `default_direct_target` is supplied (used by macOS `NETransparentProxyProvider`).
///
/// # Errors
///
/// Returns [`ProxyError::Protocol`] or [`ProxyError::Io`] on malformed or timed-out handshakes.
pub async fn peel_inbound_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    default_direct_target: Option<(String, u16)>,
) -> Result<PeeledConnection<S>, ProxyError> {
    let mut first = [0u8; 1];
    let n = timeout(HANDSHAKE_TIMEOUT, stream.read(&mut first))
        .await
        .map_err(|_| ProxyError::Timeout("client handshake timed out"))??;
    if n == 0 {
        return Err(ProxyError::Protocol("client closed before sending handshake".into()));
    }

    // 1. SOCKS5 (`0x05`)
    if first[0] == 0x05 {
        return peel_socks5(stream).await;
    }

    // 2. If byte 0 is TLS Handshake (0x16) and we have a transparent direct target, return Direct immediately.
    if first[0] == 0x16
        && let Some((host, port)) = default_direct_target
    {
        return Ok(PeeledConnection::Direct {
            stream: PrefixedStream::new(vec![0x16], stream),
            target_host: host,
            target_port: port,
        });
    }

    // 3. Read HTTP request line + headers (bounded <= 32 KiB) to distinguish CONNECT vs plain HTTP.
    let mut buf = Vec::with_capacity(512);
    buf.push(first[0]);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break Some(pos + 4);
        }
        if buf.len() >= MAX_CONNECT_HEADER_BYTES {
            break None;
        }
        // If we have a transparent direct target and the first bytes are clearly not ASCII HTTP method, stop early.
        if default_direct_target.is_some()
            && buf.len() >= 8
            && !looks_like_http_prefix(&buf)
        {
            break None;
        }
        let read_n = timeout(HANDSHAKE_TIMEOUT, stream.read(&mut tmp))
            .await
            .map_err(|_| ProxyError::Timeout("reading HTTP request header timed out"))??;
        if read_n == 0 {
            break None;
        }
        buf.extend_from_slice(&tmp[..read_n]);
    };

    let Some(hdr_end) = header_end else {
        if let Some((host, port)) = default_direct_target {
            return Ok(PeeledConnection::Direct {
                stream: PrefixedStream::new(buf, stream),
                target_host: host,
                target_port: port,
            });
        }
        return Err(ProxyError::Protocol("incomplete or invalid HTTP proxy header".into()));
    };

    let hdr_str = std::str::from_utf8(&buf[..hdr_end])
        .map_err(|_| ProxyError::Protocol("non-UTF-8 HTTP proxy header".into()))?;
    let first_line = hdr_str.lines().next().unwrap_or_default().trim();
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();

    if method.eq_ignore_ascii_case("CONNECT") {
        let (target_host, target_port) = parse_authority_host_port(target, 443)?;
        let leftover = buf[hdr_end..].to_vec();
        return Ok(PeeledConnection::Tunnel {
            stream: PrefixedStream::new(leftover, stream),
            target_host,
            target_port,
            kind: InboundProxyKind::HttpConnect,
        });
    }

    if let Some((host, port)) = extract_http_target(target, hdr_str) {
        let kind = if target.starts_with("http://") || target.starts_with("https://") {
            InboundProxyKind::HttpAbsoluteUri
        } else {
            InboundProxyKind::Direct
        };
        return Ok(PeeledConnection::PlainHttp {
            stream: PrefixedStream::new(buf, stream),
            target_host: host,
            target_port: port,
            kind,
        });
    }

    if let Some((host, port)) = default_direct_target {
        return Ok(PeeledConnection::Direct {
            stream: PrefixedStream::new(buf, stream),
            target_host: host,
            target_port: port,
        });
    }

    Err(ProxyError::Protocol(format!(
        "unable to determine target host from request line `{first_line}`"
    )))
}

async fn peel_socks5<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
) -> Result<PeeledConnection<S>, ProxyError> {
    let mut nmethods_buf = [0u8; 1];
    timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut nmethods_buf))
        .await
        .map_err(|_| ProxyError::Timeout("SOCKS5 greeting timed out"))??;
    let mut methods = vec![0u8; usize::from(nmethods_buf[0])];
    timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut methods))
        .await
        .map_err(|_| ProxyError::Timeout("SOCKS5 methods timed out"))??;

    if !methods.contains(&0x00) {
        let _ = stream.write_all(&[0x05, 0xFF]).await;
        return Err(ProxyError::Protocol("SOCKS5 client requires unsupported auth".into()));
    }
    stream.write_all(&[0x05, 0x00]).await?;

    let mut req = [0u8; 4];
    timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut req))
        .await
        .map_err(|_| ProxyError::Timeout("SOCKS5 request timed out"))??;
    if req[0] != 0x05 {
        return Err(ProxyError::Protocol("invalid SOCKS5 version in request".into()));
    }
    if req[1] != 0x01 {
        let _ = stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(ProxyError::Protocol("unsupported SOCKS5 command (only CONNECT supported)".into()));
    }

    let target_host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut ip))
                .await
                .map_err(|_| ProxyError::Timeout("SOCKS5 IPv4 addr timed out"))??;
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut len))
                .await
                .map_err(|_| ProxyError::Timeout("SOCKS5 domain len timed out"))??;
            let mut dom = vec![0u8; usize::from(len[0])];
            timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut dom))
                .await
                .map_err(|_| ProxyError::Timeout("SOCKS5 domain timed out"))??;
            String::from_utf8(dom)
                .map_err(|_| ProxyError::Protocol("non-UTF-8 SOCKS5 domain".into()))?
        }
        0x04 => {
            let mut ip = [0u8; 16];
            timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut ip))
                .await
                .map_err(|_| ProxyError::Timeout("SOCKS5 IPv6 addr timed out"))??;
            Ipv6Addr::from(ip).to_string()
        }
        _ => {
            let _ = stream
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(ProxyError::Protocol("unsupported SOCKS5 address type".into()));
        }
    };

    let mut port_buf = [0u8; 2];
    timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut port_buf))
        .await
        .map_err(|_| ProxyError::Timeout("SOCKS5 port timed out"))??;
    let target_port = u16::from_be_bytes(port_buf);

    Ok(PeeledConnection::Tunnel {
        stream: PrefixedStream::new(Vec::new(), stream),
        target_host,
        target_port,
        kind: InboundProxyKind::Socks5,
    })
}

/// Sends the protocol-appropriate tunnel established reply to the client (`200 Connection Established` or SOCKS5 `0x00`).
///
/// # Errors
///
/// Returns [`ProxyError::Io`] on write failure.
pub async fn send_tunnel_established<S: AsyncWrite + Unpin>(
    stream: &mut S,
    kind: InboundProxyKind,
) -> Result<(), ProxyError> {
    match kind {
        InboundProxyKind::HttpConnect => {
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: AdShield\r\n\r\n")
                .await?;
            stream.flush().await?;
        }
        InboundProxyKind::Socks5 => {
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            stream.flush().await?;
        }
        InboundProxyKind::HttpAbsoluteUri | InboundProxyKind::Direct => {}
    }
    Ok(())
}

/// Sends a protocol-appropriate tunnel rejection (`403 Forbidden` / `502 Bad Gateway` or SOCKS5 error code).
pub async fn send_tunnel_rejected<S: AsyncWrite + Unpin>(
    stream: &mut S,
    kind: InboundProxyKind,
    blocked_by_policy: bool,
) {
    match kind {
        InboundProxyKind::HttpConnect => {
            let resp: &[u8] = if blocked_by_policy {
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            } else {
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            };
            let _ = stream.write_all(resp).await;
            let _ = stream.flush().await;
        }
        InboundProxyKind::Socks5 => {
            let code = if blocked_by_policy { 0x02 } else { 0x04 };
            let _ = stream
                .write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            let _ = stream.flush().await;
        }
        InboundProxyKind::HttpAbsoluteUri | InboundProxyKind::Direct => {}
    }
}

fn looks_like_http_prefix(buf: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"CONNECT",
        b"GET",
        b"POST",
        b"HEAD",
        b"PUT",
        b"DELETE",
        b"OPTIONS",
        b"PATCH",
        b"TRACE",
    ];
    METHODS.iter().any(|m| {
        let len = m.len().min(buf.len());
        buf[..len].eq_ignore_ascii_case(&m[..len])
    })
}

fn extract_http_target(target: &str, headers: &str) -> Option<(String, u16)> {
    if let Some(rest) = target.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or_default();
        return parse_authority_host_port(authority, 80).ok();
    }
    if let Some(rest) = target.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or_default();
        return parse_authority_host_port(authority, 443).ok();
    }
    for line in headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("host")
        {
            return parse_authority_host_port(v.trim(), 80).ok();
        }
    }
    None
}

/// Parses `host:port`, `[ipv6]:port`, or bare `host` using `default_port`.
///
/// # Errors
///
/// Returns [`ProxyError::Protocol`] if the authority or port is invalid.
pub fn parse_authority_host_port(
    authority: &str,
    default_port: u16,
) -> Result<(String, u16), ProxyError> {
    proto_parse_authority(authority, default_port).map_err(|e| ProxyError::Protocol(e.into()))
}

/// Dynamic upstream transport stream (either plain TCP or TLS-over-TCP for HTTPS outbound proxies).
pub trait UpstreamStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> UpstreamStream for T {}

/// Boxed type-erased upstream stream ready for `AntiDpiWriter` and `hyper` / `tokio_rustls`.
pub type BoxedUpstreamStream = Box<dyn UpstreamStream>;

/// Security & transport policy for [`OutboundDialer`].
#[derive(Debug, Clone, Default)]
pub struct OutboundDialPolicy {
    pub outbound_proxy: Option<OutboundProxyConfig>,
    pub keepalive: TcpKeepaliveConfig,
    /// When `false` (default, addressing Ch 17.3), refuses dialing loopback/link-local/private targets.
    pub allow_private_targets: bool,
    pub allow_loopback_targets: bool,
    /// Optional local listener port to guard against self-chaining loops.
    pub self_listen_port: Option<u16>,
}

/// Outbound dialer supporting direct TCP (with TCP keepalive + SSRF guard + encrypted
/// [`DnsResolver`] resolution), HTTP/HTTPS CONNECT proxies (with optional Basic auth),
/// SOCKS4/4a, and SOCKS5 (with optional RFC 1929 auth).
#[derive(Debug, Clone)]
pub struct OutboundDialer {
    policy: OutboundDialPolicy,
    resolver: Option<Arc<DnsResolver>>,
}

impl OutboundDialer {
    /// Creates an [`OutboundDialer`] enforcing `policy`.
    #[must_use]
    pub fn new(policy: OutboundDialPolicy) -> Self {
        Self {
            policy,
            resolver: None,
        }
    }

    /// Attaches an encrypted [`DnsResolver`] used for all direct outbound dials (never for
    /// chained upstream proxies, which preserve domain pass-through).
    #[must_use]
    pub fn with_resolver(mut self, resolver: Arc<DnsResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// Attaches `resolver` only if no resolver is already configured on this dialer.
    #[must_use]
    pub fn with_resolver_if_absent(mut self, resolver: Arc<DnsResolver>) -> Self {
        if self.resolver.is_none() {
            self.resolver = Some(resolver);
        }
        self
    }

    /// Returns `true` when an encrypted [`DnsResolver`] is attached for direct dials.
    #[must_use]
    pub const fn has_resolver(&self) -> bool {
        self.resolver.is_some()
    }

    /// Returns `true` if a non-self-looping outbound proxy is configured and enabled.
    #[must_use]
    pub fn uses_outbound_proxy(&self) -> bool {
        self.effective_proxy().is_some()
    }

    fn effective_proxy(&self) -> Option<&OutboundProxyConfig> {
        let p = self.policy.outbound_proxy.as_ref()?;
        if !p.enabled || p.host.trim().is_empty() || p.port == 0 {
            return None;
        }
        if let Some(self_port) = self.policy.self_listen_port
            && p.port == self_port
            && is_loopback_host(&p.host)
        {
            return None;
        }
        Some(p)
    }

    /// Dials `(target_host, target_port)` directly or via the configured outbound proxy tunnel.
    ///
    /// Fails closed if the configured outbound proxy is unreachable (never falls back to direct!).
    /// When dialing directly with a [`DnsResolver`] attached, resolves target IPs exclusively
    /// through the encrypted resolver (preserving rule blocking, cache, CNAME uncloaking, and
    /// SSRF guards) instead of leaking queries to OS DNS.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::Blocked`], [`ProxyError::SsrfBlocked`], [`ProxyError::Upstream`],
    /// or [`ProxyError::Timeout`].
    pub async fn dial(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<(BoxedUpstreamStream, bool /* used_proxy */), ProxyError> {
        if let Some(proxy) = self.effective_proxy() {
            let stream = dial_via_outbound_proxy(
                proxy,
                target_host,
                target_port,
                &self.policy.keepalive,
            )
            .await?;
            return Ok((stream, true));
        }

        let trimmed_host = target_host.trim().trim_matches(|c| c == '[' || c == ']');

        // Direct dial with SSRF protection (Ch 17.3): resolve target first and inspect every candidate IP.
        if !self.policy.allow_loopback_targets && is_loopback_host(trimmed_host) {
            return Err(ProxyError::SsrfBlocked(format!(
                "refusing direct proxy dial to loopback host `{target_host}`"
            )));
        }

        let addrs: Vec<SocketAddr> = if let Ok(ip) = trimmed_host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, target_port)]
        } else if is_loopback_host(trimmed_host) {
            // Reachable only when `allow_loopback_targets == true` (RFC 6761 localhost).
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), target_port),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), target_port),
            ]
        } else if let Some(ref resolver) = self.resolver {
            let ips = timeout(
                DIAL_TIMEOUT,
                resolve_host_ips_via_resolver(resolver, trimmed_host),
            )
            .await
            .map_err(|_| ProxyError::Timeout("encrypted DNS lookup for upstream dial timed out"))??;
            ips.into_iter()
                .map(|ip| SocketAddr::new(ip, target_port))
                .collect()
        } else {
            timeout(DIAL_TIMEOUT, lookup_host((trimmed_host, target_port)))
                .await
                .map_err(|_| ProxyError::Timeout("DNS lookup for upstream dial timed out"))?
                .map_err(|e| ProxyError::Upstream(format!("resolve `{target_host}` failed: {e}")))?
                .collect()
        };

        let mut allowed_addrs = Vec::with_capacity(addrs.len());
        for addr in addrs {
            if self.is_ip_allowed(addr.ip()) {
                allowed_addrs.push(addr);
            }
        }
        if allowed_addrs.is_empty() {
            return Err(ProxyError::SsrfBlocked(format!(
                "target `{target_host}:{target_port}` resolved only to restricted loopback/private/unspecified addresses"
            )));
        }

        let mut last_err = None;
        for addr in allowed_addrs {
            match timeout(DIAL_TIMEOUT, TcpStream::connect(addr)).await {
                Ok(Ok(tcp)) => {
                    configure_tcp_socket(&tcp, &self.policy.keepalive);
                    return Ok((Box::new(tcp), false));
                }
                Ok(Err(e)) => last_err = Some(e.to_string()),
                Err(_) => last_err = Some("TCP connect timed out".into()),
            }
        }
        Err(ProxyError::Upstream(
            last_err.unwrap_or_else(|| "unable to connect to upstream".into()),
        ))
    }

    fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        if ip.is_unspecified() {
            return false;
        }
        if ip.is_loopback() {
            return self.policy.allow_loopback_targets;
        }
        if is_private_or_link_local(ip) {
            return self.policy.allow_private_targets;
        }
        true
    }
}

/// Resolves `host` to unique IPv4/IPv6 addresses through [`DnsResolver::resolve_wire`],
/// preserving domain rules, `$dnsrewrite` IPs, `$dnstype` single-family blocks, cache,
/// negative cache, `protection_enabled && block_ipv6`, CNAME uncloaking, and configured
/// encrypted upstream transports (DoH / DoT / DoQ / DNSCrypt).
async fn resolve_host_ips_via_resolver(
    resolver: &DnsResolver,
    host: &str,
) -> Result<Vec<IpAddr>, ProxyError> {
    let q_a = build_query_packet(0x1001, host, DnsRecordType::A)
        .map_err(|e| ProxyError::Upstream(format!("invalid target host `{host}`: {e}")))?;

    let cfg = resolver.config();
    let block_ipv6 = cfg.protection_enabled && cfg.block_ipv6;
    let (res_a, res_aaaa) = if block_ipv6 {
        (resolver.resolve_wire(&q_a).await, None)
    } else {
        let q_aaaa = build_query_packet(0x1002, host, DnsRecordType::Aaaa)
            .map_err(|e| ProxyError::Upstream(format!("invalid target host `{host}`: {e}")))?;
        let (a, aaaa) = tokio::join!(resolver.resolve_wire(&q_a), resolver.resolve_wire(&q_aaaa));
        (a, Some(aaaa))
    };

    let mut ips: Vec<IpAddr> = Vec::new();
    let mut saw_blocked = false;
    let mut first_err: Option<String> = None;

    for res in [Some(res_a), res_aaaa].into_iter().flatten() {
        match res {
            Ok(pkt) => match pkt.entry.outcome {
                QueryOutcome::CnameBlocked => {
                    return Err(ProxyError::Blocked(format!(
                        "DNS resolver CNAME-blocked `{host}`"
                    )));
                }
                QueryOutcome::Blocked => {
                    if pkt.entry.upstream_label == "DNS Rewrite" {
                        let rewritten = extract_dns_answer_ips(&pkt.wire);
                        if rewritten.is_empty() {
                            saw_blocked = true;
                        } else {
                            for ip in rewritten {
                                if !ips.contains(&ip) {
                                    ips.push(ip);
                                }
                            }
                        }
                    } else if pkt.entry.matched_rule.as_deref() != Some("block-ipv6") {
                        saw_blocked = true;
                    }
                }
                QueryOutcome::Allowed => {
                    for ip in extract_dns_answer_ips(&pkt.wire) {
                        if !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                }
                QueryOutcome::Error => {
                    if first_err.is_none() {
                        first_err = Some(format!("DNS resolver error for `{host}`"));
                    }
                }
            },
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e.to_string());
                }
            }
        }
    }

    if !ips.is_empty() {
        return Ok(ips);
    }

    if saw_blocked {
        return Err(ProxyError::Blocked(format!(
            "DNS resolver blocked `{host}`"
        )));
    }

    if let Some(err) = first_err {
        return Err(ProxyError::Upstream(format!(
            "encrypted DNS resolve `{host}` failed: {err}"
        )));
    }

    Err(ProxyError::Upstream(format!(
        "encrypted DNS resolve `{host}` returned no addresses"
    )))
}

/// Safely extracts `IN` `A` (type 1) and `AAAA` (type 28) answer IPs from an RFC 1035 DNS
/// response packet (RCODE == 0, QR == 1).
fn extract_dns_answer_ips(packet: &[u8]) -> Vec<IpAddr> {
    let mut out = Vec::new();
    if packet.len() < 12 {
        return out;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) == 0 || (flags & 0x000f) != 0 {
        return out;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);

    let mut offset = 12usize;
    for _ in 0..qdcount {
        let Some(after_name) = skip_dns_name(packet, offset) else {
            return out;
        };
        if after_name + 4 > packet.len() {
            return out;
        }
        offset = after_name + 4;
    }

    for _ in 0..ancount {
        let Some(after_name) = skip_dns_name(packet, offset) else {
            break;
        };
        if after_name + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
        let rclass = u16::from_be_bytes([packet[after_name + 2], packet[after_name + 3]]);
        let rdlen = usize::from(u16::from_be_bytes([
            packet[after_name + 8],
            packet[after_name + 9],
        ]));
        let rdata_start = after_name + 10;
        let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
            break;
        };
        if rdata_end > packet.len() {
            break;
        }
        if rclass == 1 {
            if rtype == 1 && rdlen == 4 {
                out.push(IpAddr::V4(Ipv4Addr::new(
                    packet[rdata_start],
                    packet[rdata_start + 1],
                    packet[rdata_start + 2],
                    packet[rdata_start + 3],
                )));
            } else if rtype == 28 && rdlen == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&packet[rdata_start..rdata_end]);
                out.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
        }
        offset = rdata_end;
    }

    out
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Option<usize> {
    while offset < packet.len() {
        let len = packet[offset];
        if len == 0 {
            return Some(offset + 1);
        }
        if (len & 0xc0) == 0xc0 {
            return (offset + 1 < packet.len()).then_some(offset + 2);
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        offset = offset.checked_add(1 + usize::from(len))?;
        if offset > packet.len() {
            return None;
        }
    }
    None
}

async fn dial_via_outbound_proxy(
    proxy: &OutboundProxyConfig,
    target_host: &str,
    target_port: u16,
    keepalive: &TcpKeepaliveConfig,
) -> Result<BoxedUpstreamStream, ProxyError> {
    let tcp = timeout(DIAL_TIMEOUT, TcpStream::connect((proxy.host.as_str(), proxy.port)))
        .await
        .map_err(|_| ProxyError::Timeout("outbound proxy connect timed out"))?
        .map_err(|e| {
            ProxyError::Upstream(format!(
                "outbound proxy {}:{} unreachable: {e}",
                proxy.host, proxy.port
            ))
        })?;
    configure_tcp_socket(&tcp, keepalive);

    match proxy.kind {
        OutboundProxyKind::Http => {
            let mut stream = tcp;
            perform_http_connect_client(&mut stream, proxy, target_host, target_port).await?;
            Ok(Box::new(stream))
        }
        OutboundProxyKind::Https => {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|e| ProxyError::Upstream(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
            let server_name = rustls::pki_types::ServerName::try_from(proxy.host.clone())
                .map_err(|_| ProxyError::Upstream(format!("invalid HTTPS proxy host `{}`", proxy.host)))?;
            let connector = TlsConnector::from(Arc::new(tls_cfg));
            let mut tls_stream = timeout(DIAL_TIMEOUT, connector.connect(server_name, tcp))
                .await
                .map_err(|_| ProxyError::Timeout("HTTPS outbound proxy TLS handshake timed out"))?
                .map_err(|e| ProxyError::Upstream(format!("HTTPS proxy TLS error: {e}")))?;
            perform_http_connect_client(&mut tls_stream, proxy, target_host, target_port).await?;
            Ok(Box::new(tls_stream))
        }
        OutboundProxyKind::Socks5 => {
            let mut stream = tcp;
            perform_socks5_client(&mut stream, proxy, target_host, target_port).await?;
            Ok(Box::new(stream))
        }
        OutboundProxyKind::Socks4 => {
            let mut stream = tcp;
            perform_socks4a_client(&mut stream, proxy, target_host, target_port).await?;
            Ok(Box::new(stream))
        }
    }
}

async fn perform_http_connect_client<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &OutboundProxyConfig,
    target_host: &str,
    target_port: u16,
) -> Result<(), ProxyError> {
    let authority = if target_host.contains(':') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(user) = proxy.username.as_deref() {
        let pass = proxy.password.as_deref().unwrap_or("");
        let creds = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        req.push_str(&format!("Proxy-Authorization: Basic {creds}\r\n"));
    }
    req.push_str("Proxy-Connection: keep-alive\r\n\r\n");

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut resp = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while resp.len() < 8192 {
        let n = timeout(DIAL_TIMEOUT, stream.read(&mut byte))
            .await
            .map_err(|_| ProxyError::Timeout("outbound HTTP CONNECT reply timed out"))??;
        if n == 0 {
            return Err(ProxyError::Upstream("outbound HTTP proxy closed during CONNECT".into()));
        }
        resp.push(byte[0]);
        if resp.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let status_line = std::str::from_utf8(&resp)
        .ok()
        .and_then(|s| s.lines().next())
        .unwrap_or_default();
    if !status_line.contains(" 200") {
        return Err(ProxyError::Upstream(format!(
            "outbound HTTP CONNECT rejected: `{status_line}`"
        )));
    }
    Ok(())
}

async fn perform_socks5_client<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &OutboundProxyConfig,
    target_host: &str,
    target_port: u16,
) -> Result<(), ProxyError> {
    let has_auth = proxy.username.is_some();
    if has_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut greeting = [0u8; 2];
    timeout(DIAL_TIMEOUT, stream.read_exact(&mut greeting))
        .await
        .map_err(|_| ProxyError::Timeout("outbound SOCKS5 greeting timed out"))??;
    if greeting[0] != 0x05 {
        return Err(ProxyError::Upstream("invalid outbound SOCKS5 version".into()));
    }
    if greeting[1] == 0x02 {
        let user = proxy.username.as_deref().unwrap_or("").as_bytes();
        let pass = proxy.password.as_deref().unwrap_or("").as_bytes();
        if user.len() > 255 || pass.len() > 255 {
            return Err(ProxyError::Upstream("SOCKS5 credentials exceed 255 bytes".into()));
        }
        let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
        auth.push(0x01);
        auth.push(user.len() as u8);
        auth.extend_from_slice(user);
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass);
        stream.write_all(&auth).await?;
        let mut auth_resp = [0u8; 2];
        timeout(DIAL_TIMEOUT, stream.read_exact(&mut auth_resp))
            .await
            .map_err(|_| ProxyError::Timeout("outbound SOCKS5 auth timed out"))??;
        if auth_resp[1] != 0x00 {
            return Err(ProxyError::Upstream("outbound SOCKS5 auth failed".into()));
        }
    } else if greeting[1] != 0x00 {
        return Err(ProxyError::Upstream(format!(
            "outbound SOCKS5 rejected auth method 0x{:02x}",
            greeting[1]
        )));
    }

    let mut req = Vec::with_capacity(7 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(IpAddr::V4(v4)) = target_host.parse::<IpAddr>() {
        req.push(0x01);
        req.extend_from_slice(&v4.octets());
    } else if let Ok(IpAddr::V6(v6)) = target_host.parse::<IpAddr>() {
        req.push(0x04);
        req.extend_from_slice(&v6.octets());
    } else {
        let hb = target_host.as_bytes();
        if hb.len() > 255 {
            return Err(ProxyError::Upstream("SOCKS5 hostname exceeds 255 bytes".into()));
        }
        req.push(0x03);
        req.push(hb.len() as u8);
        req.extend_from_slice(hb);
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    timeout(DIAL_TIMEOUT, stream.read_exact(&mut hdr))
        .await
        .map_err(|_| ProxyError::Timeout("outbound SOCKS5 connect reply timed out"))??;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(ProxyError::Upstream(format!(
            "outbound SOCKS5 connect failed (rep=0x{:02x})",
            hdr[1]
        )));
    }
    // Drain BND.ADDR + BND.PORT cleanly.
    let skip_len = match hdr[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            usize::from(l[0]) + 2
        }
        _ => return Err(ProxyError::Upstream("invalid SOCKS5 reply ATYP".into())),
    };
    let mut drain = vec![0u8; skip_len];
    stream.read_exact(&mut drain).await?;
    Ok(())
}

async fn perform_socks4a_client<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &OutboundProxyConfig,
    target_host: &str,
    target_port: u16,
) -> Result<(), ProxyError> {
    let mut req = Vec::with_capacity(16 + target_host.len());
    req.push(0x04); // VN=4
    req.push(0x01); // CD=CONNECT
    req.extend_from_slice(&target_port.to_be_bytes());
    let is_v4 = target_host.parse::<Ipv4Addr>().ok();
    match is_v4 {
        Some(ip) => req.extend_from_slice(&ip.octets()),
        None => req.extend_from_slice(&[0, 0, 0, 1]), // SOCKS4a sentinel IP
    }
    if let Some(user) = proxy.username.as_deref() {
        req.extend_from_slice(user.as_bytes());
    }
    req.push(0x00);
    if is_v4.is_none() {
        req.extend_from_slice(target_host.as_bytes());
        req.push(0x00);
    }
    stream.write_all(&req).await?;

    let mut rep = [0u8; 8];
    timeout(DIAL_TIMEOUT, stream.read_exact(&mut rep))
        .await
        .map_err(|_| ProxyError::Timeout("outbound SOCKS4a reply timed out"))??;
    if rep[1] != 0x5A {
        return Err(ProxyError::Upstream(format!(
            "outbound SOCKS4a rejected (cd=0x{:02x})",
            rep[1]
        )));
    }
    Ok(())
}

fn configure_tcp_socket(stream: &TcpStream, keepalive: &TcpKeepaliveConfig) {
    let _ = stream.set_nodelay(true);
    if keepalive.enabled {
        let ka = TcpKeepalive::new()
            .with_time(Duration::from_secs(u64::from(keepalive.interval_secs.max(5))))
            .with_interval(Duration::from_secs(u64::from(keepalive.timeout_secs.max(5))));
        let _ = SockRef::from(stream).set_tcp_keepalive(&ka);
    }
}
