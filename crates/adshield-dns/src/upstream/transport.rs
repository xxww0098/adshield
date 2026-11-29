//! Native TLS connection pool and UDP/TCP/DoT/DoH(H1+H2)/DoQ/DNSCrypt upstream transport.

use std::{
    collections::VecDeque,
    fmt,
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

#[cfg(feature = "doq")]
use std::sync::atomic::AtomicU64;

use adshield_filter::DnsRecordType;
use parking_lot::Mutex;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as RustlsError, OtherError,
    RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
};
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
use crate::{
    error::DnsError,
    stamp::cert_tbs_sha256,
    wire::{DNS_HEADER_LEN, build_query_packet, extract_answer_ips},
};

/// TTL for dynamically bootstrapped upstream hostnames (hostname-only `sdns://` / URI upstreams).
const HOST_BOOTSTRAP_CACHE_TTL: Duration = Duration::from_secs(300);

/// Error surfaced by [`PinnedServerCertVerifier`] when no certificate in the peer's
/// presented chain matches any configured `sdns://` SHA-256 `TBSCertificate` pin.
#[derive(Debug)]
struct CertPinMismatchError;

impl fmt::Display for CertPinMismatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("server certificate chain does not match any pinned sdns:// TBS SHA-256 hash")
    }
}

impl std::error::Error for CertPinMismatchError {}

/// TLS `ServerCertVerifier` enforcing DNSCrypt DNS Stamp `hashes` pinning alongside standard
/// WebPKI chain, expiry, signature, and SNI validation.
///
/// Limitation: both standard WebPKI verification (against the configured `RootCertStore`) and
/// at least one `TBSCertificate` SHA-256 hash match in `[end_entity, intermediates...]` are
/// required. Self-signed certificates without a trusted root are intentionally not accepted
/// solely by pin hash so hostname/expiry/signature checks are never bypassed; pinning a root
/// CA that the server omits from its TLS chain (RFC 8446 §4.4.2) requires pinning the leaf or
/// intermediate CA TBS certificate instead (matching the DNSCrypt stamp specification).
#[derive(Debug)]
struct PinnedServerCertVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    expected_hashes: Vec<[u8; 32]>,
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let pin_matched = std::iter::once(end_entity)
            .chain(intermediates.iter())
            .filter_map(|cert| cert_tbs_sha256(cert.as_ref()))
            .any(|digest| self.expected_hashes.contains(&digest));
        if !pin_matched {
            return Err(RustlsError::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(CertPinMismatchError)),
            )));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Fallback verifier used only if building a WebPKI verifier fails (e.g. empty root store with pins).
#[derive(Debug)]
struct RejectAllVerifier {
    reason: String,
}

#[derive(Debug)]
struct RejectReasonError(String);

impl fmt::Display for RejectReasonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RejectReasonError {}

impl ServerCertVerifier for RejectAllVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Err(RustlsError::InvalidCertificate(CertificateError::Other(
            OtherError(Arc::new(RejectReasonError(self.reason.clone()))),
        )))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::InvalidCertificate(CertificateError::Other(
            OtherError(Arc::new(RejectReasonError(self.reason.clone()))),
        )))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::InvalidCertificate(CertificateError::Other(
            OtherError(Arc::new(RejectReasonError(self.reason.clone()))),
        )))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_tls_client_config(
    root_store: RootCertStore,
    alpn_protocols: Vec<Vec<u8>>,
    cert_hashes: &[[u8; 32]],
) -> ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("ring TLS protocol versions");

    let mut config = if cert_hashes.is_empty() {
        builder
            .with_root_certificates(root_store)
            .with_no_client_auth()
    } else {
        match WebPkiServerVerifier::builder_with_provider(Arc::new(root_store), provider).build() {
            Ok(inner) => builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(PinnedServerCertVerifier {
                    inner,
                    expected_hashes: cert_hashes.to_vec(),
                }))
                .with_no_client_auth(),
            Err(err) => builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(RejectAllVerifier {
                    reason: format!("failed to build WebPKI verifier for certificate pinning: {err}"),
                }))
                .with_no_client_auth(),
        }
    };
    config.alpn_protocols = alpn_protocols;
    config
}

#[cfg(feature = "doq")]
struct PooledDoqSession {
    id: u64,
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    last_used: Instant,
}

/// Bounded DoQ connection pool retaining a single multiplexed QUIC session with idle expiry,
/// stale/closed detection, and concurrent handshake coalescing.
#[cfg(feature = "doq")]
struct DoqPool {
    session: Mutex<Option<PooledDoqSession>>,
    connect_lock: tokio::sync::Mutex<()>,
    next_id: AtomicU64,
    idle_timeout: Duration,
}

#[cfg(feature = "doq")]
impl DoqPool {
    fn new(idle_timeout: Duration) -> Self {
        Self {
            session: Mutex::new(None),
            connect_lock: tokio::sync::Mutex::new(()),
            next_id: AtomicU64::new(0),
            idle_timeout,
        }
    }

    fn checkout_fresh(&self) -> Option<(u64, quinn::Connection)> {
        let now = Instant::now();
        let mut guard = self.session.lock();
        if let Some(entry) = guard.as_mut() {
            let alive = entry.conn.close_reason().is_none()
                && now.saturating_duration_since(entry.last_used) < self.idle_timeout;
            if alive {
                entry.last_used = now;
                return Some((entry.id, entry.conn.clone()));
            }
            if let Some(stale) = guard.take() {
                stale.conn.close(0u32.into(), b"stale");
                stale.endpoint.close(0u32.into(), b"stale");
            }
        }
        None
    }

    fn install(&self, endpoint: quinn::Endpoint, conn: quinn::Connection) -> (u64, quinn::Connection) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let cloned = conn.clone();
        let mut guard = self.session.lock();
        if let Some(prev) = guard.replace(PooledDoqSession {
            id,
            endpoint,
            conn,
            last_used: Instant::now(),
        }) {
            prev.conn.close(0u32.into(), b"replaced");
            prev.endpoint.close(0u32.into(), b"replaced");
        }
        (id, cloned)
    }

    fn evict_if_matching(&self, id: u64) {
        let mut guard = self.session.lock();
        if guard.as_ref().is_some_and(|s| s.id == id)
            && let Some(evicted) = guard.take()
        {
            evicted.conn.close(0u32.into(), b"evict");
            evicted.endpoint.close(0u32.into(), b"evict");
        }
    }
}

#[cfg(feature = "doq")]
impl Drop for DoqPool {
    fn drop(&mut self) {
        if let Some(session) = self.session.get_mut().take() {
            session.conn.close(0u32.into(), b"drop");
            session.endpoint.close(0u32.into(), b"drop");
        }
    }
}

#[cfg(feature = "doq")]
enum DoqAttemptError {
    /// QUIC stream/connection transport failed (candidate for transparent reconnect on pooled conn).
    Transport(DnsError),
    /// Peer returned an invalid DoQ frame length or malformed payload.
    Protocol(DnsError),
}

#[cfg(feature = "doq")]
impl DoqAttemptError {
    fn into_dns_error(self) -> DnsError {
        match self {
            Self::Transport(err) | Self::Protocol(err) => err,
        }
    }
}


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

/// Cached dynamic bootstrap resolution `(resolved_addrs, fetched_at)`.
type ResolvedHostCache = Arc<Mutex<Option<(Vec<SocketAddr>, Instant)>>>;

/// Production network upstream supporting UDP, TCP, DoH (H2 + H1.1), DoT, DoQ, DNSCrypt,
/// and `SystemDefault` with dual-stack fallback and persistent connection pooling.
#[derive(Clone)]
pub struct NetworkUpstream {
    protocol: UpstreamProtocol,
    timeout_duration: Duration,
    tls_connector: TlsConnector,
    tls_pool: Arc<TlsPool>,
    preferred_addr_idx: Arc<AtomicUsize>,
    resolved_host_cache: ResolvedHostCache,
    #[cfg(feature = "doh-h2")]
    h2_sender: Arc<tokio::sync::Mutex<Option<h2::client::SendRequest<bytes::Bytes>>>>,
    #[cfg(feature = "doq")]
    doq_client_config: Option<quinn::ClientConfig>,
    #[cfg(feature = "doq")]
    doq_pool: Arc<DoqPool>,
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
        let cert_hashes = protocol.cert_hashes().to_vec();

        #[cfg(feature = "doq")]
        let doq_client_config = if matches!(protocol, UpstreamProtocol::Doq { .. }) {
            let doq_tls_cfg =
                build_tls_client_config(root_store.clone(), vec![b"doq".to_vec()], &cert_hashes);
            quinn::crypto::rustls::QuicClientConfig::try_from(doq_tls_cfg)
                .ok()
                .map(|quic_crypto| {
                    let mut cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
                    let mut transport_cfg = quinn::TransportConfig::default();
                    let quic_idle = idle_timeout.max(Duration::from_secs(5));
                    if let Ok(idle) = quinn::IdleTimeout::try_from(quic_idle) {
                        transport_cfg.max_idle_timeout(Some(idle));
                    }
                    cfg.transport_config(Arc::new(transport_cfg));
                    cfg
                })
        } else {
            None
        };

        let alpn_protocols = match &protocol {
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
        let config = build_tls_client_config(root_store, alpn_protocols, &cert_hashes);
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
            resolved_host_cache: Arc::new(Mutex::new(None)),
            #[cfg(feature = "doh-h2")]
            h2_sender: Arc::new(tokio::sync::Mutex::new(None)),
            #[cfg(feature = "doq")]
            doq_client_config,
            #[cfg(feature = "doq")]
            doq_pool: Arc::new(DoqPool::new(idle_timeout)),
            #[cfg(feature = "dnscrypt")]
            dnscrypt_client,
        }
    }

    /// Returns the configured protocol.
    #[must_use]
    pub const fn protocol(&self) -> &UpstreamProtocol {
        &self.protocol
    }

    fn rotate_addrs(&self, addrs: Vec<SocketAddr>) -> Vec<(usize, SocketAddr)> {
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

    fn ordered_addrs(&self) -> Vec<(usize, SocketAddr)> {
        self.rotate_addrs(self.protocol.socket_addrs())
    }

    /// Returns ordered target socket addresses, dynamically bootstrapping hostname-only
    /// `Doh` / `Dot` / `Doq` protocols via configured bootstrap resolvers or OS DNS when
    /// no static server IP is pinned.
    async fn resolve_ordered_addrs(&self) -> Result<Vec<(usize, SocketAddr)>, DnsError> {
        let static_addrs = self.protocol.socket_addrs();
        if !static_addrs.is_empty() {
            return Ok(self.rotate_addrs(static_addrs));
        }

        let Some((server_name, port, bootstrap_resolvers)) = self.protocol.hostname_target() else {
            return Ok(Vec::new());
        };

        {
            let guard = self.resolved_host_cache.lock();
            if let Some((cached, fetched_at)) = guard.as_ref()
                && !cached.is_empty()
                && fetched_at.elapsed() < HOST_BOOTSTRAP_CACHE_TTL
            {
                return Ok(self.rotate_addrs(cached.clone()));
            }
        }

        let mut resolved = Vec::new();
        if !bootstrap_resolvers.is_empty() {
            let per_resolver_timeout = self.timeout_duration.min(Duration::from_secs(2));
            resolved = Self::bootstrap_resolve_via_udp(
                server_name,
                port,
                bootstrap_resolvers,
                per_resolver_timeout,
            )
            .await;
        }

        if resolved.is_empty()
            && let Ok(iter) = tokio::net::lookup_host((server_name, port)).await
        {
            for addr in iter {
                if !addr.ip().is_unspecified() && !resolved.contains(&addr) {
                    resolved.push(addr);
                }
            }
        }

        if resolved.is_empty() {
            return Err(DnsError::Upstream(format!(
                "failed to resolve upstream hostname `{server_name}:{port}`"
            )));
        }

        *self.resolved_host_cache.lock() = Some((resolved.clone(), Instant::now()));
        Ok(self.rotate_addrs(resolved))
    }

    async fn bootstrap_resolve_via_udp(
        server_name: &str,
        port: u16,
        resolvers: &[SocketAddr],
        per_resolver_timeout: Duration,
    ) -> Vec<SocketAddr> {
        let Ok(a_query) = build_query_packet(0x4141, server_name, DnsRecordType::A) else {
            return Vec::new();
        };
        let Ok(aaaa_query) = build_query_packet(0x4142, server_name, DnsRecordType::Aaaa) else {
            return Vec::new();
        };

        for &resolver in resolvers {
            let (a_res, aaaa_res) = tokio::join!(
                timeout(
                    per_resolver_timeout,
                    Self::exchange_udp_single(resolver, &a_query)
                ),
                timeout(
                    per_resolver_timeout,
                    Self::exchange_udp_single(resolver, &aaaa_query)
                ),
            );

            let mut addrs = Vec::new();
            for res in [a_res, aaaa_res] {
                if let Ok(Ok(resp)) = res
                    && let Ok(ips) = extract_answer_ips(&resp)
                {
                    for ip in ips {
                        if !ip.is_unspecified() {
                            let sock = SocketAddr::new(ip, port);
                            if !addrs.contains(&sock) {
                                addrs.push(sock);
                            }
                        }
                    }
                }
            }
            if !addrs.is_empty() {
                return addrs;
            }
        }
        Vec::new()
    }

    async fn connect_tls(&self, server_name: &str) -> Result<TlsStream<TcpStream>, DnsError> {
        let ordered = self.resolve_ordered_addrs().await?;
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

        if self.protocol.socket_addrs().is_empty() {
            *self.resolved_host_cache.lock() = None;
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
    async fn doq_roundtrip(
        conn: &quinn::Connection,
        frame_len: &[u8; 2],
        zeroed_query: &[u8],
        orig_txid: [u8; 2],
    ) -> Result<Vec<u8>, DoqAttemptError> {
        let (mut send, mut recv) = conn.open_bi().await.map_err(|e| {
            DoqAttemptError::Transport(DnsError::Upstream(format!("DoQ open_bi failed: {e}")))
        })?;
        send.write_all(frame_len).await.map_err(|e| {
            DoqAttemptError::Transport(DnsError::Upstream(format!("DoQ write failed: {e}")))
        })?;
        send.write_all(zeroed_query).await.map_err(|e| {
            DoqAttemptError::Transport(DnsError::Upstream(format!("DoQ write failed: {e}")))
        })?;
        send.finish().map_err(|e| {
            DoqAttemptError::Transport(DnsError::Upstream(format!("DoQ finish failed: {e}")))
        })?;

        let mut len_buf = [0u8; 2];
        recv.read_exact(&mut len_buf).await.map_err(|e| {
            DoqAttemptError::Transport(DnsError::Upstream(format!("DoQ read length failed: {e}")))
        })?;
        let resp_len = usize::from(u16::from_be_bytes(len_buf));
        if !(DNS_HEADER_LEN..=MAX_DNS_RESPONSE_BYTES).contains(&resp_len) {
            return Err(DoqAttemptError::Protocol(DnsError::MalformedPacket(
                "invalid DoQ response length",
            )));
        }
        let mut resp = vec![0u8; resp_len];
        recv.read_exact(&mut resp).await.map_err(|e| {
            DoqAttemptError::Transport(DnsError::Upstream(format!("DoQ read body failed: {e}")))
        })?;
        resp[0] = orig_txid[0];
        resp[1] = orig_txid[1];
        Ok(resp)
    }

    #[cfg(feature = "doq")]
    async fn connect_doq(
        &self,
        server_name: &str,
    ) -> Result<(u64, quinn::Connection), DnsError> {
        let _connect_guard = self.doq_pool.connect_lock.lock().await;
        if let Some(existing) = self.doq_pool.checkout_fresh() {
            return Ok(existing);
        }

        let client_cfg = self
            .doq_client_config
            .clone()
            .ok_or_else(|| DnsError::Upstream("DoQ client configuration unavailable".into()))?;
        let ordered = self.resolve_ordered_addrs().await?;
        if ordered.is_empty() {
            return Err(DnsError::Upstream(
                "no DoQ upstream addresses configured".into(),
            ));
        }

        let per_attempt_cap = if ordered.len() > 1 {
            let divisor = u32::try_from(ordered.len()).unwrap_or(u32::MAX);
            (self.timeout_duration / divisor)
                .max(Duration::from_millis(50).min(self.timeout_duration))
        } else {
            self.timeout_duration
        };

        let mut last_err = None;
        for (pos, (idx, addr)) in ordered.iter().enumerate() {
            let bind_addr: SocketAddr = if addr.is_ipv4() {
                SocketAddr::from(([0, 0, 0, 0], 0))
            } else {
                SocketAddr::from(([0u16; 8], 0))
            };
            let dial_fut = async {
                let mut endpoint = quinn::Endpoint::client(bind_addr)?;
                endpoint.set_default_client_config(client_cfg.clone());
                let conn = endpoint
                    .connect(*addr, server_name)
                    .map_err(|e| DnsError::Upstream(format!("DoQ connect setup failed: {e}")))?
                    .await
                    .map_err(|e| DnsError::Upstream(format!("DoQ handshake failed: {e}")))?;
                Ok::<_, DnsError>((endpoint, conn))
            };
            let attempt = if pos + 1 < ordered.len() {
                match timeout(per_attempt_cap, dial_fut).await {
                    Ok(res) => res,
                    Err(_) => Err(DnsError::Timeout),
                }
            } else {
                dial_fut.await
            };

            match attempt {
                Ok((endpoint, conn)) => {
                    self.preferred_addr_idx.store(*idx, Ordering::Relaxed);
                    return Ok(self.doq_pool.install(endpoint, conn));
                }
                Err(err) => last_err = Some(err),
            }
        }

        if self.protocol.socket_addrs().is_empty() {
            *self.resolved_host_cache.lock() = None;
        }
        Err(last_err.unwrap_or_else(|| DnsError::Upstream("DoQ connect failed".into())))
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

        // RFC 9250 §4.2.1: clients MUST set DNS Message ID to 0 on DoQ queries.
        let orig_txid = [query_wire[0], query_wire[1]];
        let mut zeroed_query = query_wire.to_vec();
        zeroed_query[0] = 0;
        zeroed_query[1] = 0;
        let frame_len = (zeroed_query.len() as u16).to_be_bytes();

        // Fast path: reuse pooled multiplexed QUIC session if healthy and fresh.
        if let Some((conn_id, conn)) = self.doq_pool.checkout_fresh() {
            match Self::doq_roundtrip(&conn, &frame_len, &zeroed_query, orig_txid).await {
                Ok(resp) => return Ok(resp),
                Err(DoqAttemptError::Protocol(err)) => {
                    self.doq_pool.evict_if_matching(conn_id);
                    return Err(err);
                }
                Err(DoqAttemptError::Transport(_)) => {
                    self.doq_pool.evict_if_matching(conn_id);
                }
            }
        }

        let (conn_id, conn) = self.connect_doq(server_name).await?;
        match Self::doq_roundtrip(&conn, &frame_len, &zeroed_query, orig_txid).await {
            Ok(resp) => Ok(resp),
            Err(err) => {
                self.doq_pool.evict_if_matching(conn_id);
                Err(err.into_dns_error())
            }
        }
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
