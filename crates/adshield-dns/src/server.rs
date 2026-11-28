//! Live asynchronous local UDP + TCP dual-stack DNS proxy server backed by [`DnsResolver`].

use std::{net::SocketAddr, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Semaphore, watch},
    task::JoinHandle,
    time::timeout,
};

use crate::{error::DnsError, resolver::DnsResolver};

/// Default upper bound on concurrent in-flight DNS resolution tasks in [`LocalDnsServer`].
pub const DEFAULT_MAX_INFLIGHT_QUERIES: usize = 64;

/// Idle timeout per TCP DNS client connection (RFC 7766 keep-alive).
const TCP_CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum incoming TCP DNS query size (64 KiB).
const MAX_TCP_DNS_QUERY_BYTES: usize = 65_535;

/// Running local UDP + TCP dual-stack DNS proxy server bound to a localhost port.
#[derive(Debug)]
pub struct LocalDnsServer {
    local_addr: SocketAddr,
    tcp_addr: Option<SocketAddr>,
    shutdown_tx: watch::Sender<bool>,
    udp_handle: Option<JoinHandle<()>>,
    tcp_handle: Option<JoinHandle<()>>,
}

impl LocalDnsServer {
    /// Binds a local UDP + TCP DNS server at `bind_addr` (e.g. `127.0.0.1:0` for an ephemeral port)
    /// and starts serving DNS queries through `resolver` with [`DEFAULT_MAX_INFLIGHT_QUERIES`]
    /// bounded concurrency.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Io`] if the UDP socket fails to bind.
    pub async fn start(
        bind_addr: SocketAddr,
        resolver: Arc<DnsResolver>,
    ) -> Result<Self, DnsError> {
        Self::start_with_concurrency(bind_addr, resolver, DEFAULT_MAX_INFLIGHT_QUERIES).await
    }

    /// Binds a local UDP + TCP DNS server at `bind_addr` and bounds concurrent in-flight resolution
    /// tasks to at most `max_inflight.max(1)` via a shared [`Semaphore`].
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Io`] if the UDP socket fails to bind.
    pub async fn start_with_concurrency(
        bind_addr: SocketAddr,
        resolver: Arc<DnsResolver>,
        max_inflight: usize,
    ) -> Result<Self, DnsError> {
        let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
        let local_addr = socket.local_addr()?;
        let max_inflight = max_inflight.max(1);
        let (shutdown_tx, mut udp_shutdown_rx) = watch::channel(false);
        let concurrency = Arc::new(Semaphore::new(max_inflight));

        // Best-effort bind TCP on the exact same address/port so DNS-over-TCP (RFC 1035 §4.2.2)
        // works seamlessly alongside UDP on the same endpoint.
        let (tcp_addr, tcp_handle) = match TcpListener::bind(local_addr).await {
            Ok(listener) => {
                let bound_tcp = listener.local_addr().ok();
                let mut tcp_shutdown_rx = shutdown_tx.subscribe();
                let tcp_res = Arc::clone(&resolver);
                let tcp_sem = Arc::clone(&concurrency);
                let handle = tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            biased;
                            _ = tcp_shutdown_rx.changed() => {
                                if *tcp_shutdown_rx.borrow() {
                                    break;
                                }
                            }
                            accepted = listener.accept() => {
                                let Ok((stream, _peer)) = accepted else {
                                    continue;
                                };
                                let _ = stream.set_nodelay(true);
                                let res = Arc::clone(&tcp_res);
                                let sem = Arc::clone(&tcp_sem);
                                tokio::spawn(async move {
                                    serve_tcp_dns_client(stream, res, sem).await;
                                });
                            }
                        }
                    }
                });
                (bound_tcp, Some(handle))
            }
            Err(err) => {
                tracing::debug!(
                    port = local_addr.port(),
                    error = %err,
                    "Local TCP DNS listener unavailable on UDP port; continuing UDP-only"
                );
                (None, None)
            }
        };

        tracing::debug!(
            port = local_addr.port(),
            tcp_enabled = tcp_addr.is_some(),
            max_inflight,
            "Local UDP+TCP DNS server started"
        );

        let task_socket = Arc::clone(&socket);
        let udp_handle = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let permit = tokio::select! {
                    biased;
                    _ = udp_shutdown_rx.changed() => {
                        if *udp_shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    acquired = Arc::clone(&concurrency).acquire_owned() => {
                        match acquired {
                            Ok(permit) => permit,
                            Err(_) => break,
                        }
                    }
                };

                tokio::select! {
                    biased;
                    _ = udp_shutdown_rx.changed() => {
                        if *udp_shutdown_rx.borrow() {
                            break;
                        }
                    }
                    recv_res = task_socket.recv_from(&mut buf) => {
                        let Ok((len, peer)) = recv_res else {
                            continue;
                        };
                        let query = buf[..len].to_vec();
                        let sock = Arc::clone(&task_socket);
                        let res = Arc::clone(&resolver);
                        tokio::spawn(async move {
                            let _permit = permit;
                            match res.resolve_wire(&query).await {
                                Ok(resolved) => {
                                    if let Err(err) = sock.send_to(&resolved.wire, peer).await {
                                        tracing::warn!(
                                            error_kind = ?err.kind(),
                                            "Failed to send UDP DNS reply"
                                        );
                                    }
                                }
                                Err(err) => {
                                    tracing::debug!(
                                        error_kind = sanitized_error_label(&err),
                                        "UDP DNS query failed"
                                    );
                                }
                            }
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            tcp_addr,
            shutdown_tx,
            udp_handle: Some(udp_handle),
            tcp_handle,
        })
    }

    /// Returns the actual bound UDP socket address (useful when bound with port `0`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the bound TCP DNS socket address, when TCP listening succeeded on the same port.
    #[must_use]
    pub const fn tcp_addr(&self) -> Option<SocketAddr> {
        self.tcp_addr
    }

    /// Signals the background UDP and TCP loops to stop and awaits shutdown.
    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.udp_handle.take() {
            let _ = handle.await;
        }
        if let Some(handle) = self.tcp_handle.take() {
            let _ = handle.await;
        }
        tracing::debug!(
            port = self.local_addr.port(),
            "Local UDP+TCP DNS server stopped"
        );
    }
}

impl Drop for LocalDnsServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.udp_handle.take() {
            handle.abort();
        }
        if let Some(handle) = self.tcp_handle.take() {
            handle.abort();
        }
    }
}

/// Serves one persistent RFC 1035 / RFC 7766 TCP DNS client connection (2-byte length-prefixed frames).
async fn serve_tcp_dns_client(
    mut stream: TcpStream,
    resolver: Arc<DnsResolver>,
    concurrency: Arc<Semaphore>,
) {
    loop {
        let mut len_buf = [0u8; 2];
        let read_len = timeout(TCP_CLIENT_IDLE_TIMEOUT, stream.read_exact(&mut len_buf)).await;
        match read_len {
            Ok(Ok(_)) => {}
            _ => break,
        }
        let query_len = usize::from(u16::from_be_bytes(len_buf));
        if query_len == 0 || query_len > MAX_TCP_DNS_QUERY_BYTES {
            break;
        }
        let mut query = vec![0u8; query_len];
        if timeout(TCP_CLIENT_IDLE_TIMEOUT, stream.read_exact(&mut query))
            .await
            .is_err()
        {
            break;
        }
        let Ok(_permit) = concurrency.acquire().await else {
            break;
        };
        match resolver.resolve_wire(&query).await {
            Ok(resolved) => {
                let Ok(resp_len) = u16::try_from(resolved.wire.len()) else {
                    break;
                };
                if stream.write_all(&resp_len.to_be_bytes()).await.is_err()
                    || stream.write_all(&resolved.wire).await.is_err()
                    || stream.flush().await.is_err()
                {
                    break;
                }
            }
            Err(err) => {
                tracing::debug!(
                    error_kind = sanitized_error_label(&err),
                    "TCP DNS query failed"
                );
                break;
            }
        }
    }
}

/// Maps a [`DnsError`] to a static category label without exposing queried domains or client IPs.
const fn sanitized_error_label(err: &DnsError) -> &'static str {
    match err {
        DnsError::MalformedPacket(_) => "malformed_packet",
        DnsError::CompressionLoop => "compression_loop",
        DnsError::InvalidDomain(_) => "invalid_domain",
        DnsError::MalformedTunPacket(_) => "malformed_tun_packet",
        DnsError::Timeout => "timeout",
        DnsError::Upstream(_) => "upstream_error",
        DnsError::Io(_) => "io_error",
    }
}
