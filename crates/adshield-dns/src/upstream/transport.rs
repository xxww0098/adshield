//! Native TLS connection pool and UDP/TCP/DoT/DoH(H1+H2)/DoQ/DNSCrypt upstream transport.

use std::{
    collections::VecDeque,
    io,
    net::SocketAddr,
    sync::{Arc, atomic::{AtomicUsize, Ordering}},
    time::{Duration, Instant},
};

use parking_lot::Mutex;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};

use super::{
    DEFAULT_TLS_POOL_IDLE_TIMEOUT, DEFAULT_UPSTREAM_TIMEOUT, ExchangeFuture,
    MAX_DNS_RESPONSE_BYTES, MAX_POOLED_TLS_CONNECTIONS, UpstreamProtocol, UpstreamTransport,
    http_framing::{HttpDetailedStatus, parse_http_dns_response, try_parse_http_dns_response_detailed},
};
use crate::{error::DnsError, wire::DNS_HEADER_LEN};


struct PooledTlsStream {
    stream: TlsStream<TcpStream>,
    last_used: Instant,
}

struct TlsPool {
    entries: Mutex<VecDeque<PooledTlsStream>>,
    idle_timeout: Duration,
}

impl TlsPool {
    fn new(idle_timeout: Duration) -> Self {
        Self {
            entries: Mutex::new(VecDeque::with_capacity(MAX_POOLED_TLS_CONNECTIONS)),
            idle_timeout,
        }
    }

    fn pop_fresh(&self) -> Option<TlsStream<TcpStream>> {
        let now = Instant::now();
        let mut guard = self.entries.lock();
        while let Some(entry) = guard.pop_back() {
            if now.saturating_duration_since(entry.last_used) < self.idle_timeout {
                return Some(entry.stream);
            }
        }
        None
    }

    fn push(&self, stream: TlsStream<TcpStream>) {
        let now = Instant::now();
        let mut guard = self.entries.lock();
        guard.retain(|e| now.saturating_duration_since(e.last_used) < self.idle_timeout);
        while guard.len() >= MAX_POOLED_TLS_CONNECTIONS {
            guard.pop_front();
        }
        guard.push_back(PooledTlsStream {
            stream,
            last_used: now,
        });
    }
}

enum DohAttemptError {
    /// Transport failed before any response bytes arrived (typical stale keep-alive socket).
    StaleTransport(DnsError),
    /// Server responded with an HTTP error, malformed payload, or mid-body failure.
    Protocol(DnsError),
}

impl DohAttemptError {
    fn into_dns_error(self) -> DnsError {
        match self {
            Self::StaleTransport(err) | Self::Protocol(err) => err,
        }
    }
}

/// Production network upstream supporting UDP, TCP, DoH (H2 + H1.1), DoT, DoQ, DNSCrypt,
/// and `SystemDefault` with dual-stack fallback and persistent connection pooling.
#[derive(Clone)]
pub struct NetworkUpstream {
    protocol: UpstreamProtocol,
    timeout_duration: Duration,
    tls_connector: TlsConnector,
    tls_pool: Arc<TlsPool>,
    preferred_addr_idx: Arc<AtomicUsize>,
    #[cfg(feature = "doh-h2")]
    h2_sender: Arc<tokio::sync::Mutex<Option<h2::client::SendRequest<bytes::Bytes>>>>,
    #[cfg(feature = "doq")]
    doq_root_store: Arc<RootCertStore>,
    #[cfg(feature = "dnscrypt")]
    dnscrypt_client: Option<Arc<crate::dnscrypt::DnscryptClient>>,
}

impl std::fmt::Debug for NetworkUpstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkUpstream")
            .field("protocol", &self.protocol)
            .field("timeout_duration", &self.timeout_duration)
            .finish_non_exhaustive()
    }
}

impl NetworkUpstream {
    /// Creates a new [`NetworkUpstream`] with standard Mozilla WebPKI root certificates.
    #[must_use]
    pub fn new(protocol: UpstreamProtocol) -> Self {
        Self::with_timeout(protocol, DEFAULT_UPSTREAM_TIMEOUT)
    }

    /// Creates a new [`NetworkUpstream`] with a custom per-query timeout.
    #[must_use]
    pub fn with_timeout(protocol: UpstreamProtocol, timeout_duration: Duration) -> Self {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self::with_root_store_and_idle_timeout(
            protocol,
            timeout_duration,
            root_store,
            DEFAULT_TLS_POOL_IDLE_TIMEOUT,
        )
    }

    #[cfg(test)]
    pub(crate) fn with_custom_root_store(
        protocol: UpstreamProtocol,
        timeout_duration: Duration,
        root_store: RootCertStore,
        idle_timeout: Duration,
    ) -> Self {
        Self::with_root_store_and_idle_timeout(
            protocol,
            timeout_duration,
            root_store,
            idle_timeout,
        )
    }

    fn with_root_store_and_idle_timeout(
        protocol: UpstreamProtocol,
        timeout_duration: Duration,
        root_store: RootCertStore,
        idle_timeout: Duration,
    ) -> Self {
        #[cfg(feature = "doq")]
        let doq_root_store = Arc::new(root_store.clone());

        let mut config = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("ring TLS protocol versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
        config.alpn_protocols = match &protocol {
            UpstreamProtocol::Doh { .. } => {
                #[cfg(feature = "doh-h2")]
                {
                    vec![b"h2".to_vec(), b"http/1.1".to_vec()]
                }
                #[cfg(not(feature = "doh-h2"))]
                {
                    vec![b"http/1.1".to_vec()]
                }
            }
            UpstreamProtocol::Dot { .. } => vec![b"dot".to_vec()],
            UpstreamProtocol::Doq { .. } => vec![b"doq".to_vec()],
            UpstreamProtocol::Udp { .. }
            | UpstreamProtocol::Tcp { .. }
            | UpstreamProtocol::Dnscrypt { .. }
            | UpstreamProtocol::SystemDefault { .. } => Vec::new(),
        };
        let tls_connector = TlsConnector::from(Arc::new(config));

        #[cfg(feature = "dnscrypt")]
        let dnscrypt_client = match &protocol {
            UpstreamProtocol::Dnscrypt {
                addr,
                provider_name,
                provider_pk,
            } => Some(Arc::new(crate::dnscrypt::DnscryptClient::new(
                *addr,
                provider_name.clone(),
                *provider_pk,
            ))),
            _ => None,
        };

        Self {
            protocol,
            timeout_duration,
            tls_connector,
            tls_pool: Arc::new(TlsPool::new(idle_timeout)),
            preferred_addr_idx: Arc::new(AtomicUsize::new(0)),
            #[cfg(feature = "doh-h2")]
            h2_sender: Arc::new(tokio::sync::Mutex::new(None)),
            #[cfg(feature = "doq")]
            doq_root_store,
            #[cfg(feature = "dnscrypt")]
            dnscrypt_client,
        }
    }

    /// Returns the configured protocol.
    #[must_use]
    pub const fn protocol(&self) -> &UpstreamProtocol {
        &self.protocol
    }

    fn ordered_addrs(&self) -> Vec<(usize, SocketAddr)> {
        let addrs = self.protocol.socket_addrs();
        if addrs.is_empty() {
            return Vec::new();
        }
        let start = self.preferred_addr_idx.load(Ordering::Relaxed) % addrs.len();
        (0..addrs.len())
            .map(|offset| {
                let idx = (start + offset) % addrs.len();
                (idx, addrs[idx])
            })
            .collect()
    }

    async fn connect_tls(&self, server_name: &str) -> Result<TlsStream<TcpStream>, DnsError> {
        let ordered = self.ordered_addrs();
        if ordered.is_empty() {
            return Err(DnsError::Upstream(
                "no upstream socket addresses configured".into(),
            ));
        }

        let per_attempt_cap = if ordered.len() > 1 {
            let divisor = u32::try_from(ordered.len()).unwrap_or(u32::MAX);
            (self.timeout_duration / divisor)
                .max(Duration::from_millis(50).min(self.timeout_duration))
        } else {
            self.timeout_duration
        };

        let mut last_err: Option<DnsError> = None;
        for (pos, (idx, addr)) in ordered.iter().enumerate() {
            let sni = ServerName::try_from(server_name.to_owned()).map_err(|err| {
                DnsError::Upstream(format!("invalid TLS SNI `{server_name}`: {err}"))
            })?;

            let connect_fut = async {
                let tcp = TcpStream::connect(*addr).await?;
                let _ = tcp.set_nodelay(true);
                self.tls_connector
                    .connect(sni, tcp)
                    .await
                    .map_err(|err| DnsError::Upstream(format!("TLS handshake failed: {err}")))
            };

            let attempt = if pos + 1 < ordered.len() {
                match timeout(per_attempt_cap, connect_fut).await {
                    Ok(res) => res,
                    Err(_) => Err(DnsError::Timeout),
                }
            } else {
                connect_fut.await
            };

            match attempt {
                Ok(stream) => {
                    self.preferred_addr_idx.store(*idx, Ordering::Relaxed);
                    return Ok(stream);
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| DnsError::Upstream("TLS connection failed".into())))
    }

    async fn exchange_udp_single(
        addr: SocketAddr,
        query_wire: &[u8],
    ) -> Result<Vec<u8>, DnsError> {
        let expected_txid = [query_wire[0], query_wire[1]];

        let bind_addr: SocketAddr = if addr.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        };
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(addr).await?;
        sock.send(query_wire).await?;

        let mut buf = vec![0u8; 4096];
        loop {
            let n = sock.recv(&mut buf).await?;
            if n >= DNS_HEADER_LEN
                && buf[0] == expected_txid[0]
                && buf[1] == expected_txid[1]
                && (buf[2] & 0x80) != 0
            {
                buf.truncate(n);
                return Ok(buf);
            }
        }
    }

    async fn exchange_udp(&self, query_wire: &[u8]) -> Result<Vec<u8>, DnsError> {
        if query_wire.len() < 2 {
            return Err(DnsError::MalformedPacket("DNS query shorter than 2 bytes"));
        }
        let ordered = self.ordered_addrs();
        if ordered.is_empty() {
            return Err(DnsError::Upstream(
                "no UDP upstream addresses configured".into(),
            ));
        }
        self.exchange_udp_over_list(&ordered, query_wire).await
    }

    async fn exchange_udp_over_list(
        &self,
        ordered: &[(usize, SocketAddr)],
        query_wire: &[u8],
    ) -> Result<Vec<u8>, DnsError> {
        let per_attempt_cap = if ordered.len() > 1 {
            let divisor = u32::try_from(ordered.len()).unwrap_or(u32::MAX);
            (self.timeout_duration / divisor)
                .max(Duration::from_millis(50).min(self.timeout_duration))
        } else {
            self.timeout_duration
        };

        let mut last_err: Option<DnsError> = None;
        for (pos, (idx, addr)) in ordered.iter().enumerate() {
            let attempt = if pos + 1 < ordered.len() {
                match timeout(
                    per_attempt_cap,
                    Self::exchange_udp_single(*addr, query_wire),
                )
                .await
                {
                    Ok(res) => res,
                    Err(_) => Err(DnsError::Timeout),
                }
            } else {
                Self::exchange_udp_single(*addr, query_wire).await
            };

            match attempt {
                Ok(resp) => {
                    self.preferred_addr_idx.store(*idx, Ordering::Relaxed);
                    return Ok(resp);
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| DnsError::Upstream("UDP exchange failed".into())))
    }

    async fn exchange_tcp(&self, query_wire: &[u8]) -> Result<Vec<u8>, DnsError> {
        let len = u16::try_from(query_wire.len())
            .map_err(|_| DnsError::MalformedPacket("DNS query exceeds 64 KiB"))?;
        let ordered = self.ordered_addrs();
        if ordered.is_empty() {
            return Err(DnsError::Upstream(
                "no TCP upstream addresses configured".into(),
            ));
        }
        let mut last_err = None;
        for (idx, addr) in ordered {
            let res: Result<Vec<u8>, DnsError> = async {
                let mut stream = TcpStream::connect(addr).await?;
                let _ = stream.set_nodelay(true);
                stream.write_all(&len.to_be_bytes()).await?;
                stream.write_all(query_wire).await?;
                stream.flush().await?;
                let mut len_buf = [0u8; 2];
                stream.read_exact(&mut len_buf).await?;
                let resp_len = usize::from(u16::from_be_bytes(len_buf));
                if resp_len == 0 || resp_len > MAX_DNS_RESPONSE_BYTES {
                    return Err(DnsError::MalformedPacket("invalid TCP DNS frame length"));
                }
                let mut resp = vec![0u8; resp_len];
                stream.read_exact(&mut resp).await?;
                Ok(resp)
            }
            .await;
            match res {
                Ok(resp) => {
                    self.preferred_addr_idx.store(idx, Ordering::Relaxed);
                    return Ok(resp);
                }
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| DnsError::Upstream("TCP exchange failed".into())))
    }

    async fn dot_roundtrip(
        tls: &mut TlsStream<TcpStream>,
        query_wire: &[u8],
    ) -> Result<Vec<u8>, DnsError> {
        let len = u16::try_from(query_wire.len())
            .map_err(|_| DnsError::MalformedPacket("DNS query exceeds 64 KiB"))?;

        tls.write_all(&len.to_be_bytes()).await?;
        tls.write_all(query_wire).await?;
        tls.flush().await?;

        let mut len_buf = [0u8; 2];
        tls.read_exact(&mut len_buf).await?;
        let resp_len = usize::from(u16::from_be_bytes(len_buf));
        if resp_len == 0 || resp_len > MAX_DNS_RESPONSE_BYTES {
            return Err(DnsError::MalformedPacket(
                "invalid DoT response frame length",
            ));
        }

        let mut resp = vec![0u8; resp_len];
        tls.read_exact(&mut resp).await?;
        Ok(resp)
    }

    async fn exchange_dot(
        &self,
        server_name: &str,
        query_wire: &[u8],
    ) -> Result<Vec<u8>, DnsError> {
        if u16::try_from(query_wire.len()).is_err() {
            return Err(DnsError::MalformedPacket("DNS query exceeds 64 KiB"));
        }

        if let Some(mut pooled) = self.tls_pool.pop_fresh() {
            match Self::dot_roundtrip(&mut pooled, query_wire).await {
                Ok(resp) => {
                    self.tls_pool.push(pooled);
                    return Ok(resp);
                }
                Err(_) => {
                    drop(pooled);
                }
            }
        }

        let mut tls = self.connect_tls(server_name).await?;
        let resp = Self::dot_roundtrip(&mut tls, query_wire).await?;
        self.tls_pool.push(tls);
        Ok(resp)
    }

    #[cfg(feature = "doh-h2")]
    async fn doh_h2_roundtrip(
        sender: &mut h2::client::SendRequest<bytes::Bytes>,
        server_name: &str,
        port: u16,
        path: &str,
        query_wire: &[u8],
    ) -> Result<Vec<u8>, DnsError> {
        let authority = if port == 443 {
            server_name.to_owned()
        } else {
            format!("{server_name}:{port}")
        };
        let uri = http::Uri::builder()
            .scheme("https")
            .authority(authority.as_str())
            .path_and_query(path)
            .build()
            .map_err(|e| DnsError::Upstream(format!("invalid DoH H2 URI: {e}")))?;
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri(uri)
            .header(http::header::CONTENT_TYPE, "application/dns-message")
            .header(http::header::ACCEPT, "application/dns-message")
            .body(())
            .map_err(|e| DnsError::Upstream(format!("failed building H2 request: {e}")))?;

        let mut ready = sender
            .clone()
            .ready()
            .await
            .map_err(|e| DnsError::Upstream(format!("DoH H2 sender not ready: {e}")))?;
        let (resp_fut, mut send_stream) = ready
            .send_request(req, false)
            .map_err(|e| DnsError::Upstream(format!("DoH H2 send failed: {e}")))?;
        send_stream
            .send_data(bytes::Bytes::copy_from_slice(query_wire), true)
            .map_err(|e| DnsError::Upstream(format!("DoH H2 body send failed: {e}")))?;

        let response = resp_fut
            .await
            .map_err(|e| DnsError::Upstream(format!("DoH H2 response failed: {e}")))?;
        let status = response.status();
        if !status.is_success() {
            return Err(DnsError::Upstream(format!(
                "DoH H2 upstream returned HTTP {}",
                status.as_u16()
            )));
        }

        let mut body_stream = response.into_body();
        let mut body = Vec::with_capacity(512);
        while let Some(chunk_res) = body_stream.data().await {
            let chunk = chunk_res
                .map_err(|e| DnsError::Upstream(format!("DoH H2 body read error: {e}")))?;
            if body.len().saturating_add(chunk.len()) > MAX_DNS_RESPONSE_BYTES {
                return Err(DnsError::Upstream(
                    "DoH H2 response exceeded maximum DNS size".into(),
                ));
            }
            body.extend_from_slice(&chunk);
            let _ = body_stream.flow_control().release_capacity(chunk.len());
        }
        Ok(body)
    }

    async fn doh_roundtrip(
        tls: &mut TlsStream<TcpStream>,
        server_name: &str,
        port: u16,
        path: &str,
        query_wire: &[u8],
    ) -> Result<(Vec<u8>, bool), DohAttemptError> {
        let host_header = if port == 443 {
            server_name.to_owned()
        } else {
            format!("{server_name}:{port}")
        };
        let request_head = format!(
            "POST {path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Content-Type: application/dns-message\r\n\
         Accept: application/dns-message\r\n\
         Content-Length: {}\r\n\
         Connection: keep-alive\r\n\r\n",
            query_wire.len()
        );
        tls.write_all(request_head.as_bytes())
            .await
            .map_err(|err| DohAttemptError::StaleTransport(DnsError::Io(err)))?;
        tls.write_all(query_wire)
            .await
            .map_err(|err| DohAttemptError::StaleTransport(DnsError::Io(err)))?;
        tls.flush()
            .await
            .map_err(|err| DohAttemptError::StaleTransport(DnsError::Io(err)))?;

        let mut raw = Vec::with_capacity(1024);
        let mut chunk = [0u8; 4096];
        loop {
            match tls.read(&mut chunk).await {
                Ok(0) => {
                    if raw.is_empty() {
                        return Err(DohAttemptError::StaleTransport(DnsError::Upstream(
                            "DoH connection closed before response".into(),
                        )));
                    }
                    break;
                }
                Ok(n) => {
                    raw.extend_from_slice(&chunk[..n]);
                    if raw.len() > MAX_DNS_RESPONSE_BYTES + 8192 {
                        return Err(DohAttemptError::Protocol(DnsError::Upstream(
                            "DoH HTTP response exceeded size limit".into(),
                        )));
                    }
                    match try_parse_http_dns_response_detailed(&raw)
                        .map_err(DohAttemptError::Protocol)?
                    {
                        HttpDetailedStatus::Complete(parsed) => {
                            let reusable = parsed.keep_alive && raw.len() == parsed.consumed;
                            return Ok((parsed.body, reusable));
                        }
                        HttpDetailedStatus::Incomplete => {}
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::UnexpectedEof && !raw.is_empty() => {
                    break;
                }
                Err(err) => {
                    return if raw.is_empty() {
                        Err(DohAttemptError::StaleTransport(DnsError::Io(err)))
                    } else {
                        Err(DohAttemptError::Protocol(DnsError::Io(err)))
                    };
                }
            }
        }

        let body = parse_http_dns_response(&raw).map_err(DohAttemptError::Protocol)?;
        Ok((body, false))
    }

    async fn exchange_doh(
        &self,
        server_name: &str,
        port: u16,
        path: &str,
        query_wire: &[u8],
    ) -> Result<Vec<u8>, DnsError> {
        // Fast path: reuse multiplexed HTTP/2 connection if already established.
        #[cfg(feature = "doh-h2")]
        {
            let existing = self.h2_sender.lock().await.clone();
            if let Some(mut sender) = existing {
                match Self::doh_h2_roundtrip(&mut sender, server_name, port, path, query_wire)
                    .await
                {
                    Ok(body) => return Ok(body),
                    Err(_) => {
                        *self.h2_sender.lock().await = None;
                    }
                }
            }
        }

        if let Some(mut pooled) = self.tls_pool.pop_fresh() {
            match Self::doh_roundtrip(&mut pooled, server_name, port, path, query_wire).await {
                Ok((body, reusable)) => {
                    if reusable {
                        self.tls_pool.push(pooled);
                    }
                    return Ok(body);
                }
                Err(DohAttemptError::StaleTransport(_)) => {
                    drop(pooled);
                }
                Err(DohAttemptError::Protocol(err)) => {
                    return Err(err);
                }
            }
        }

        let mut tls = self.connect_tls(server_name).await?;

        #[cfg(feature = "doh-h2")]
        if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
            let (mut sender, conn) = h2::client::handshake(tls)
                .await
                .map_err(|e| DnsError::Upstream(format!("DoH H2 handshake failed: {e}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            *self.h2_sender.lock().await = Some(sender.clone());
            return Self::doh_h2_roundtrip(&mut sender, server_name, port, path, query_wire)
                .await;
        }

        let (body, reusable) =
            Self::doh_roundtrip(&mut tls, server_name, port, path, query_wire)
                .await
                .map_err(DohAttemptError::into_dns_error)?;
        if reusable {
            self.tls_pool.push(tls);
        }
        Ok(body)
    }

    #[cfg(feature = "doq")]
    async fn exchange_doq(
        &self,
        server_name: &str,
        query_wire: &[u8],
    ) -> Result<Vec<u8>, DnsError> {
        if query_wire.len() < DNS_HEADER_LEN || u16::try_from(query_wire.len()).is_err() {
            return Err(DnsError::MalformedPacket("invalid DNS query size for DoQ"));
        }
        let ordered = self.ordered_addrs();
        if ordered.is_empty() {
            return Err(DnsError::Upstream("no DoQ upstream addresses configured".into()));
        }

        let mut tls_cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| DnsError::Upstream(format!("DoQ TLS provider error: {e}")))?
        .with_root_certificates((*self.doq_root_store).clone())
        .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![b"doq".to_vec()];
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| DnsError::Upstream(format!("DoQ TLS config error: {e}")))?;
        let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));

        // RFC 9250 §4.2.1: clients MUST set DNS Message ID to 0 on DoQ queries.
        let orig_txid = [query_wire[0], query_wire[1]];
        let mut zeroed_query = query_wire.to_vec();
        zeroed_query[0] = 0;
        zeroed_query[1] = 0;
        let frame_len = (zeroed_query.len() as u16).to_be_bytes();

        let mut last_err = None;
        for (idx, addr) in ordered {
            let bind_addr: SocketAddr = if addr.is_ipv4() {
                SocketAddr::from(([0, 0, 0, 0], 0))
            } else {
                SocketAddr::from(([0u16; 8], 0))
            };
            let attempt: Result<Vec<u8>, DnsError> = async {
                let mut endpoint = quinn::Endpoint::client(bind_addr)?;
                endpoint.set_default_client_config(client_cfg.clone());
                let conn = endpoint
                    .connect(addr, server_name)
                    .map_err(|e| DnsError::Upstream(format!("DoQ connect setup failed: {e}")))?
                    .await
                    .map_err(|e| DnsError::Upstream(format!("DoQ handshake failed: {e}")))?;
                let (mut send, mut recv) = conn
                    .open_bi()
                    .await
                    .map_err(|e| DnsError::Upstream(format!("DoQ open_bi failed: {e}")))?;
                send.write_all(&frame_len)
                    .await
                    .map_err(|e| DnsError::Upstream(format!("DoQ write failed: {e}")))?;
                send.write_all(&zeroed_query)
                    .await
                    .map_err(|e| DnsError::Upstream(format!("DoQ write failed: {e}")))?;
                send.finish()
                    .map_err(|e| DnsError::Upstream(format!("DoQ finish failed: {e}")))?;

                let mut len_buf = [0u8; 2];
                recv.read_exact(&mut len_buf)
                    .await
                    .map_err(|e| DnsError::Upstream(format!("DoQ read length failed: {e}")))?;
                let resp_len = usize::from(u16::from_be_bytes(len_buf));
                if !(DNS_HEADER_LEN..=MAX_DNS_RESPONSE_BYTES).contains(&resp_len) {
                    return Err(DnsError::MalformedPacket("invalid DoQ response length"));
                }
                let mut resp = vec![0u8; resp_len];
                recv.read_exact(&mut resp)
                    .await
                    .map_err(|e| DnsError::Upstream(format!("DoQ read body failed: {e}")))?;
                resp[0] = orig_txid[0];
                resp[1] = orig_txid[1];
                conn.close(0u32.into(), b"done");
                Ok(resp)
            }
            .await;

            match attempt {
                Ok(resp) => {
                    self.preferred_addr_idx.store(idx, Ordering::Relaxed);
                    return Ok(resp);
                }
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| DnsError::Upstream("DoQ exchange failed".into())))
    }

    #[cfg(not(feature = "doq"))]
    async fn exchange_doq(
        &self,
        _server_name: &str,
        _query_wire: &[u8],
    ) -> Result<Vec<u8>, DnsError> {
        Err(DnsError::Upstream(
            "DoQ upstream requires the `adshield-dns/doq` feature".into(),
        ))
    }

    async fn exchange_dnscrypt(&self, query_wire: &[u8]) -> Result<Vec<u8>, DnsError> {
        #[cfg(feature = "dnscrypt")]
        {
            let client = self
                .dnscrypt_client
                .as_ref()
                .ok_or_else(|| DnsError::Upstream("missing DNSCrypt client".into()))?;
            client.exchange(query_wire).await
        }
        #[cfg(not(feature = "dnscrypt"))]
        {
            let _ = query_wire;
            Err(DnsError::Upstream(
                "DNSCrypt upstream requires the `adshield-dns/dnscrypt` feature".into(),
            ))
        }
    }

    async fn exchange_system_default(
        &self,
        query_wire: &[u8],
        original_dst: Option<SocketAddr>,
    ) -> Result<Vec<u8>, DnsError> {
        if let Some(dst) = original_dst
            && !dst.ip().is_loopback()
            && !dst.ip().is_unspecified()
        {
            return Self::exchange_udp_single(dst, query_wire).await;
        }
        let ordered = self.ordered_addrs();
        if ordered.is_empty() {
            return Err(DnsError::Upstream("no system DNS servers discovered".into()));
        }
        self.exchange_udp_over_list(&ordered, query_wire).await
    }
}

impl UpstreamTransport for NetworkUpstream {
    fn exchange<'a>(&'a self, query_wire: &'a [u8]) -> ExchangeFuture<'a> {
        self.exchange_with_origin(query_wire, None)
    }

    fn exchange_with_origin<'a>(
        &'a self,
        query_wire: &'a [u8],
        original_dst: Option<SocketAddr>,
    ) -> ExchangeFuture<'a> {
        Box::pin(async move {
            let fut = async {
                match &self.protocol {
                    UpstreamProtocol::Udp { .. } => self.exchange_udp(query_wire).await,
                    UpstreamProtocol::Tcp { .. } => self.exchange_tcp(query_wire).await,
                    UpstreamProtocol::Dot { server_name, .. } => {
                        self.exchange_dot(server_name, query_wire).await
                    }
                    UpstreamProtocol::Doh {
                        server_name,
                        port,
                        path,
                        ..
                    } => {
                        self.exchange_doh(server_name, *port, path, query_wire)
                            .await
                    }
                    UpstreamProtocol::Doq { server_name, .. } => {
                        self.exchange_doq(server_name, query_wire).await
                    }
                    UpstreamProtocol::Dnscrypt { .. } => {
                        self.exchange_dnscrypt(query_wire).await
                    }
                    UpstreamProtocol::SystemDefault { .. } => {
                        self.exchange_system_default(query_wire, original_dst).await
                    }
                }
            };

            timeout(self.timeout_duration, fut)
                .await
                .map_err(|_| DnsError::Timeout)?
        })
    }
}
