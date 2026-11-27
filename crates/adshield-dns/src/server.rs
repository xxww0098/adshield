//! Live asynchronous local UDP DNS proxy server backed by [`DnsResolver`].

use std::{net::SocketAddr, sync::Arc};

use tokio::{
    net::UdpSocket,
    sync::{Semaphore, watch},
    task::JoinHandle,
};

use crate::{error::DnsError, resolver::DnsResolver};

/// Default upper bound on concurrent in-flight DNS resolution tasks in [`LocalDnsServer`].
pub const DEFAULT_MAX_INFLIGHT_QUERIES: usize = 64;

/// Running local UDP DNS proxy server bound to a localhost port.
#[derive(Debug)]
pub struct LocalDnsServer {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    handle: Option<JoinHandle<()>>,
}

impl LocalDnsServer {
    /// Binds a local UDP DNS socket at `bind_addr` (e.g. `127.0.0.1:0` for an ephemeral port)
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

    /// Binds a local UDP DNS socket at `bind_addr` and bounds concurrent in-flight resolution
    /// tasks to at most `max_inflight.max(1)` via a [`Semaphore`].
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
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let concurrency = Arc::new(Semaphore::new(max_inflight));
        tracing::info!(%local_addr, max_inflight, "Local UDP DNS server started");

        let task_socket = Arc::clone(&socket);
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                // Acquire a concurrency permit before receiving the next datagram so in-flight
                // tasks stay strictly bounded while shutdown still interrupts immediately.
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
                            Ok(permit) => permit,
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
                                        tracing::warn!(%peer, error = %err, "Failed to send DNS reply");
                                    }
                                }
                                Err(err) => {
                                    tracing::debug!(%peer, error = %err, "DNS query failed");
                                }
                            }
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            shutdown_tx,
            handle: Some(handle),
        })
    }

    /// Returns the actual bound socket address (useful when bound with port `0`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Signals the background receive loop to stop and awaits shutdown.
    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.handle.take() {
            let _ = handle.await;
        }
        tracing::info!(local_addr = %self.local_addr, "Local UDP DNS server stopped");
    }
}

impl Drop for LocalDnsServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}
