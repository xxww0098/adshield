//! Multi-upstream parallel racing and sequential failover orchestrator.

#[cfg(not(target_arch = "wasm32"))]
use std::{net::SocketAddr, sync::Arc};

use serde::{Deserialize, Serialize};

#[cfg(not(target_arch = "wasm32"))]
use super::{ExchangeFuture, UpstreamTransport};
#[cfg(not(target_arch = "wasm32"))]
use crate::error::DnsError;

/// Strategy used by [`MultiUpstream`] when multiple primary upstreams are configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum UpstreamStrategy {
    /// Try primary upstreams in order until one succeeds.
    #[default]
    Sequential,
    /// Race all primary upstreams concurrently and return the fastest valid response.
    ParallelRace,
}

/// Composite upstream supporting parallel racing, primary-to-fallback failover, and SERVFAIL handling.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
pub struct MultiUpstream {
    primaries: Vec<Arc<dyn UpstreamTransport>>,
    fallbacks: Vec<Arc<dyn UpstreamTransport>>,
    strategy: UpstreamStrategy,
    fallback_on_failure: bool,
}

#[cfg(not(target_arch = "wasm32"))]
impl MultiUpstream {
    /// Creates a [`MultiUpstream`] combining primary and fallback upstream transports.
    #[must_use]
    pub fn new(
        primaries: Vec<Arc<dyn UpstreamTransport>>,
        fallbacks: Vec<Arc<dyn UpstreamTransport>>,
        strategy: UpstreamStrategy,
        fallback_on_failure: bool,
    ) -> Self {
        Self {
            primaries,
            fallbacks,
            strategy,
            fallback_on_failure,
        }
    }

    async fn exchange_list(
        list: &[Arc<dyn UpstreamTransport>],
        strategy: UpstreamStrategy,
        query_wire: &[u8],
        original_dst: Option<SocketAddr>,
    ) -> Result<Vec<u8>, DnsError> {
        if list.is_empty() {
            return Err(DnsError::Upstream("no upstreams configured".into()));
        }
        if strategy == UpstreamStrategy::ParallelRace && list.len() > 1 {
            let mut set = tokio::task::JoinSet::new();
            for up in list {
                let u = Arc::clone(up);
                let q = query_wire.to_vec();
                set.spawn(async move { u.exchange_with_origin(&q, original_dst).await });
            }
            let mut last_err = None;
            while let Some(res) = set.join_next().await {
                match res {
                    Ok(Ok(resp)) => {
                        set.abort_all();
                        return Ok(resp);
                    }
                    Ok(Err(err)) => last_err = Some(err),
                    Err(join_err) => {
                        last_err = Some(DnsError::Upstream(format!(
                            "upstream task failed: {join_err}"
                        )));
                    }
                }
            }
            return Err(last_err
                .unwrap_or_else(|| DnsError::Upstream("all parallel upstreams failed".into())));
        }

        let mut last_err = None;
        for up in list {
            match up.exchange_with_origin(query_wire, original_dst).await {
                Ok(resp) => return Ok(resp),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| DnsError::Upstream("all upstreams failed".into())))
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl UpstreamTransport for MultiUpstream {
    fn exchange<'a>(&'a self, query_wire: &'a [u8]) -> ExchangeFuture<'a> {
        self.exchange_with_origin(query_wire, None)
    }

    fn exchange_with_origin<'a>(
        &'a self,
        query_wire: &'a [u8],
        original_dst: Option<SocketAddr>,
    ) -> ExchangeFuture<'a> {
        Box::pin(async move {
            match Self::exchange_list(&self.primaries, self.strategy, query_wire, original_dst)
                .await
            {
                Ok(resp) => Ok(resp),
                Err(primary_err) => {
                    if self.fallback_on_failure && !self.fallbacks.is_empty() {
                        Self::exchange_list(
                            &self.fallbacks,
                            UpstreamStrategy::Sequential,
                            query_wire,
                            original_dst,
                        )
                        .await
                        .or(Err(primary_err))
                    } else {
                        Err(primary_err)
                    }
                }
            }
        })
    }
}
