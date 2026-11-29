//! C-ABI boundary (`extern "C"`) and Tokio-backed `NetExtEngine` linking Swift's
//! `NETransparentProxyProvider` into the Rust `FlowGate`, immutable container `mmap`
//! snapshot manager, in-process `DnsResolver`, `adshield-proxy` `Peel -> Filter -> Wrap`
//! pipeline with bounded 256 KiB per-flow backpressure credit windows, and two-leg HTTP/3 MITM.

use std::{
    collections::{HashMap, VecDeque},
    ffi::{CStr, CString, c_char, c_int},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use adshield_dns::{
    DnsResolver, MultiUpstream, NetworkUpstream, ResolverConfig, UpstreamStrategy,
    UpstreamTransport, parse_upstream_uri, upstream_preset_by_id,
};
use adshield_filter::{FilterEngine, FilterEngineBuilder, OwnedSnapshot};
use adshield_proto::ServiceConfig;
use adshield_proxy::{
    ComputedNeRuleSet, FilterPipeline, HostNetworkContext, HttpRuleIndex, OutboundDialPolicy,
    OutboundDialer, PipelineContext, serve_client_stream,
};
use adshield_tls::{IntermediateCaMaterial, TlsMitmEngine};
use parking_lot::Mutex;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf},
    runtime::Runtime,
    sync::watch,
    task::JoinHandle,
};
use zeroize::Zeroizing;

use crate::{
    flow_gate::{
        FlowAppMeta, FlowGate, FlowGateDecision, FlowTarget, UdpDatagramAction,
        parse_endpoint_target,
    },
    h3_mitm::{
        ChannelUdpSocket, VirtualUdpClientReader, VirtualUdpClientWriter, run_h3_mitm_session,
    },
    reconfig::{ReconfigPlan, ReconfigStateMachine},
    snapshot_container::SnapshotContainer,
};

/// Bounded 256 KiB credit window per TCP flow bridging Swift `NEAppProxyTCPFlow` into Rust
/// (prevents high-speed download OOM inside the SysExt sandbox).
pub const TCP_FLOW_BRIDGE_WINDOW_BYTES: usize = 256 * 1024;

/// Maximum buffered passthrough-replay queues retained at once to bound sandbox memory.
const MAX_UDP_REPLAY_QUEUES: usize = 256;

/// I/O return codes matching `include/adshield_netext.h`.
pub const ADSHIELD_IO_EOF: i64 = 0;
pub const ADSHIELD_IO_ERR: i64 = -1;
pub const ADSHIELD_IO_TIMEOUT: i64 = -2;

/// UDP routing return codes matching `include/adshield_netext.h`.
pub const ADSHIELD_UDP_PASSTHROUGH_RAW: c_int = 0;
pub const ADSHIELD_UDP_DISPATCH_DNS: c_int = 1;
pub const ADSHIELD_UDP_DROP: c_int = 2;
pub const ADSHIELD_UDP_BUFFER_QUIC_MORE: c_int = 3;
pub const ADSHIELD_UDP_MITM_HTTP3: c_int = 4;
pub const ADSHIELD_UDP_PASSTHROUGH_REPLAY: c_int = 5;

/// Active Rust-side state for one `NEAppProxyTCPFlow` with split read/write halves so concurrent
/// Swift read and write threads NEVER deadlock against each other.
struct ActiveTcpFlow {
    read_half: tokio::sync::Mutex<ReadHalf<DuplexStream>>,
    write_half: tokio::sync::Mutex<Option<WriteHalf<DuplexStream>>>,
    close_tx: watch::Sender<bool>,
    close_rx: watch::Receiver<bool>,
}

/// Active Rust-side state for one bridged QUIC / HTTP/3 MITM session.
struct ActiveH3Session {
    client_addr: SocketAddr,
    writer: VirtualUdpClientWriter,
    reader: tokio::sync::Mutex<VirtualUdpClientReader>,
    close_tx: watch::Sender<bool>,
    close_rx: watch::Receiver<bool>,
    task: Mutex<Option<JoinHandle<()>>>,
}

/// Rust-side routing outcome for [`NetExtEngine::route_udp_datagram_bridge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpBridgeOutcome {
    PassThroughRaw,
    DispatchDnsInProcess,
    Drop,
    BufferQuicInitialMore,
    MitmHttp3 { session_id: u64 },
    PassThroughReplay { replay_id: u64 },
}

impl UdpBridgeOutcome {
    /// Returns the matching C-ABI integer code and optional session/replay handle ID.
    #[must_use]
    pub const fn to_c_code_and_id(self) -> (c_int, u64) {
        match self {
            Self::PassThroughRaw => (ADSHIELD_UDP_PASSTHROUGH_RAW, 0),
            Self::DispatchDnsInProcess => (ADSHIELD_UDP_DISPATCH_DNS, 0),
            Self::Drop => (ADSHIELD_UDP_DROP, 0),
            Self::BufferQuicInitialMore => (ADSHIELD_UDP_BUFFER_QUIC_MORE, 0),
            Self::MitmHttp3 { session_id } => (ADSHIELD_UDP_MITM_HTTP3, session_id),
            Self::PassThroughReplay { replay_id } => (ADSHIELD_UDP_PASSTHROUGH_REPLAY, replay_id),
        }
    }
}

/// Complete Rust runtime owned by the macOS `NETransparentProxyProvider` process.
pub struct NetExtEngine {
    runtime: Option<Runtime>,
    container: SnapshotContainer,
    flow_gate: Arc<FlowGate>,
    reconfig: Arc<ReconfigStateMachine>,
    pipeline_ctx: Arc<PipelineContext>,
    tcp_flows: Mutex<HashMap<u64, Arc<ActiveTcpFlow>>>,
    h3_sessions: Mutex<HashMap<u64, Arc<ActiveH3Session>>>,
    udp_replay_queues: Mutex<HashMap<u64, VecDeque<Vec<u8>>>>,
    udp_replay_order: Mutex<VecDeque<u64>>,
    next_flow_id: AtomicU64,
}

impl Drop for NetExtEngine {
    fn drop(&mut self) {
        self.close_all_h3_sessions();
        let drained_tcp: Vec<Arc<ActiveTcpFlow>> = {
            let mut guard = self.tcp_flows.lock();
            guard.drain().map(|(_, f)| f).collect()
        };
        for flow in drained_tcp {
            let _ = flow.close_tx.send(true);
        }
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_timeout(Duration::from_millis(250));
        }
    }
}

impl std::fmt::Debug for NetExtEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetExtEngine")
            .field("container", &self.container.root_dir())
            .field("state", &self.reconfig.state())
            .field("snapshot_gen", &self.flow_gate.active_snapshot_generation())
            .finish()
    }
}

impl NetExtEngine {
    /// Boots the SysExt engine directly from its own root-owned `container_dir` using
    /// last-known-good `config.json` and immutable `mmap` snapshot (`rules.<gen>.bin`) —
    /// enabling full protection at macOS boot with zero main UI dependency (Ch 17.10).
    ///
    /// # Errors
    ///
    /// Returns an error string if the container or Tokio runtime cannot initialize.
    pub fn boot(container_dir: impl Into<PathBuf>) -> Result<Self, String> {
        let container = SnapshotContainer::open(container_dir).map_err(|e| e.to_string())?;
        let initial_cfg = container.load_last_known_config();
        let reconfig = Arc::new(ReconfigStateMachine::new(initial_cfg.clone()));
        let flow_gate = Arc::new(FlowGate::new(initial_cfg.clone(), false));

        let resolver = Arc::new(DnsResolver::with_default_upstream(
            Arc::new(FilterEngine::empty()),
            ResolverConfig::from_service_config(&initial_cfg),
        ));
        sync_resolver_upstream_from_config(&resolver, &initial_cfg, &[]);

        let tls = Arc::new(TlsMitmEngine::new());
        let filters = Arc::new(FilterPipeline::new(
            initial_cfg,
            Arc::new(HttpRuleIndex::empty()),
        ));
        let pipeline_ctx = Arc::new(PipelineContext::new(resolver, tls, filters));

        if let Ok(Some(snap)) = container.load_last_known_snapshot() {
            install_snapshot_into_engines(&flow_gate, &pipeline_ctx, snap)?;
        }

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("adshield-netext")
            .build()
            .map_err(|e| e.to_string())?;

        reconfig.mark_ready();

        Ok(Self {
            runtime: Some(runtime),
            container,
            flow_gate,
            reconfig,
            pipeline_ctx,
            tcp_flows: Mutex::new(HashMap::new()),
            h3_sessions: Mutex::new(HashMap::new()),
            udp_replay_queues: Mutex::new(HashMap::new()),
            udp_replay_order: Mutex::new(VecDeque::new()),
            next_flow_id: AtomicU64::new(1),
        })
    }

    fn runtime_ref(&self) -> Result<&Runtime, String> {
        self.runtime
            .as_ref()
            .ok_or_else(|| "NetExtEngine runtime shut down".to_owned())
    }

    /// Returns the active [`FlowGate`].
    #[must_use]
    pub fn flow_gate(&self) -> &Arc<FlowGate> {
        &self.flow_gate
    }

    /// Returns the live [`ReconfigStateMachine`].
    #[must_use]
    pub fn reconfig(&self) -> &Arc<ReconfigStateMachine> {
        &self.reconfig
    }

    /// Returns the shared [`PipelineContext`].
    #[must_use]
    pub fn pipeline_ctx(&self) -> &Arc<PipelineContext> {
        &self.pipeline_ctx
    }

    /// Persists and applies a full [`ServiceConfig`] reconfiguration, updating the live
    /// `DnsResolver` upstream, `FilterPipeline` config, and `FlowGate`, and returning the
    /// computed [`ReconfigPlan`] (with A/B/C NE rules + UDP epoch bump).
    ///
    /// # Errors
    ///
    /// Returns an error string if persisting `config.json` fails.
    pub fn apply_config(
        &self,
        cfg: ServiceConfig,
        host_ctx: &HostNetworkContext,
    ) -> Result<ReconfigPlan, String> {
        self.container.save_config(&cfg).map_err(|e| e.to_string())?;
        self.flow_gate.set_config(cfg.clone());
        self.pipeline_ctx.filters.set_config(cfg.clone());
        self.pipeline_ctx
            .resolver
            .update_config(|rc| rc.apply_service_config(&cfg));
        sync_resolver_upstream_from_config(
            &self.pipeline_ctx.resolver,
            &cfg,
            &host_ctx.system_dns_servers,
        );
        let plan = self.reconfig.apply_network_reconfig(&cfg, host_ctx);
        if plan.close_active_udp_flows {
            self.flow_gate.prune_quic_buffers();
            self.close_all_h3_sessions();
        }
        Ok(plan)
    }

    /// Computes live A/B/C NE rules on an OS network change event (`SCDynamicStore`).
    #[must_use]
    pub fn compute_ne_rules_for_network_change(
        &self,
        host_ctx: &HostNetworkContext,
    ) -> ComputedNeRuleSet {
        self.reconfig.apply_host_network_change(host_ctx)
    }

    /// Stages and verifies an immutable `ADSHSNAP` file inside the SysExt container and swaps
    /// it atomically into `FlowGate`, `DnsResolver` (`FilterEngine` + `$network`), AND
    /// `FilterPipeline` (`HttpRuleIndex`) via `RuleHotSwap` (zero connection interruption!).
    ///
    /// # Errors
    ///
    /// Returns an error string if BLAKE3 validation, `mmap` staging, or index rebuild fails.
    pub fn reload_staged_snapshot(&self, staged_path: &std::path::Path) -> Result<u64, String> {
        self.reconfig.run_rule_hot_swap(|| {
            let (mapped, desc) = self
                .container
                .ingest_staged_snapshot_file(staged_path)
                .map_err(|e| e.to_string())?;
            install_snapshot_into_engines(&self.flow_gate, &self.pipeline_ctx, mapped)?;
            Ok(desc.generation)
        })
    }

    /// Installs an ephemeral in-memory 24-hour Intermediate CA received from `adshield-helper`
    /// over root-to-root XPC (private key never touches disk inside SysExt sandbox).
    ///
    /// # Errors
    ///
    /// Returns an error string if the DER cert or PKCS#8 private key is invalid.
    pub fn install_intermediate_ca(
        &self,
        intermediate_der: Vec<u8>,
        root_der: Vec<u8>,
        key_pkcs8_der: Zeroizing<Vec<u8>>,
        ttl_secs: u64,
    ) -> Result<(), String> {
        let ca = IntermediateCaMaterial::from_der(
            intermediate_der,
            key_pkcs8_der,
            root_der.clone(),
            Duration::from_secs(ttl_secs),
        )
        .map_err(|e| e.to_string())?;
        self.pipeline_ctx.tls.install_intermediate_ca(ca);
        self.pipeline_ctx.filters.set_root_ca_der(Some(root_der));
        Ok(())
    }

    /// Resolves a raw DNS wire query in-process (zero loopback listen port needed!).
    ///
    /// # Errors
    ///
    /// Returns an error string if DNS resolution fails.
    pub fn resolve_dns_wire_sync(&self, query_wire: &[u8]) -> Result<Vec<u8>, String> {
        let rt = self.runtime_ref()?;
        let resolver = Arc::clone(&self.pipeline_ctx.resolver);
        let q = query_wire.to_vec();
        rt.block_on(async move { resolver.resolve_wire(&q).await })
            .map(|r| r.wire)
            .map_err(|e| e.to_string())
    }

    /// Opens a bounded-window (256 KiB) virtual TCP flow task feeding `adshield-proxy`'s
    /// `ProxyPeelStage -> Peel -> Filter -> Wrap` pipeline and returns its numeric `flow_id`.
    pub fn open_tcp_flow(
        &self,
        dst_host: String,
        dst_port: u16,
        app_name: Option<String>,
    ) -> u64 {
        let Some(rt) = self.runtime.as_ref() else {
            return 0;
        };
        let flow_id = self.next_flow_id.fetch_add(1, Ordering::Relaxed);
        let (swift_side, proxy_side) = tokio::io::duplex(TCP_FLOW_BRIDGE_WINDOW_BYTES);
        let (read_half, write_half) = tokio::io::split(swift_side);
        let (close_tx, close_rx) = watch::channel(false);

        let handle = Arc::new(ActiveTcpFlow {
            read_half: tokio::sync::Mutex::new(read_half),
            write_half: tokio::sync::Mutex::new(Some(write_half)),
            close_tx,
            close_rx,
        });
        self.tcp_flows.lock().insert(flow_id, handle);

        let normalized_host = match parse_endpoint_target(&dst_host) {
            Some(FlowTarget::Ip(ip)) => ip.to_string(),
            Some(FlowTarget::Domain(dom)) => dom,
            None => dst_host,
        };

        let ctx = Arc::clone(&self.pipeline_ctx);
        let cfg = ctx.filters.config();
        let dialer = OutboundDialer::new(OutboundDialPolicy {
            outbound_proxy: cfg.network.outbound_proxy.clone().filter(|p| p.enabled),
            keepalive: cfg.network.tcp_keepalive,
            allow_private_targets: cfg.network.filter_local_networks,
            allow_loopback_targets: cfg.network.filter_loopback_connections,
            self_listen_port: None,
        });

        rt.spawn(async move {
            serve_client_stream(
                proxy_side,
                ctx,
                dialer,
                Some((normalized_host, dst_port)),
                app_name,
            )
            .await;
        });

        flow_id
    }

    /// Pushes client bytes read from `NEAppProxyTCPFlow.readData` into the bounded 256 KiB bridge.
    /// An empty slice signals clean client half-close (EOF / FIN).
    ///
    /// # Errors
    ///
    /// Returns an error string if the flow ID is unknown or the pipe is closed.
    pub fn push_tcp_client_bytes(&self, flow_id: u64, data: &[u8]) -> Result<(), String> {
        if data.is_empty() {
            return self.finish_tcp_client_write(flow_id);
        }
        let rt = self.runtime_ref()?;
        let flow = self
            .tcp_flows
            .lock()
            .get(&flow_id)
            .cloned()
            .ok_or_else(|| "unknown flow_id".to_owned())?;
        let owned = data.to_vec();
        rt.block_on(async move {
            let mut close_rx = flow.close_rx.clone();
            if *close_rx.borrow() {
                return Err("tcp flow closed".to_owned());
            }
            let mut guard = flow.write_half.lock().await;
            let Some(ref mut writer) = *guard else {
                return Err("tcp client write half already closed".to_owned());
            };
            tokio::select! {
                biased;
                _ = close_rx.changed() => Err("tcp flow closed".to_owned()),
                res = writer.write_all(&owned) => res.map_err(|e| e.to_string()),
            }
        })
    }

    /// Signals client-side half-close (TCP FIN) on a bridged flow while keeping server->client
    /// reads open so any final response bytes can drain cleanly.
    ///
    /// # Errors
    ///
    /// Returns an error string if the flow ID is unknown or shutdown fails.
    pub fn finish_tcp_client_write(&self, flow_id: u64) -> Result<(), String> {
        let rt = self.runtime_ref()?;
        let flow = self
            .tcp_flows
            .lock()
            .get(&flow_id)
            .cloned()
            .ok_or_else(|| "unknown flow_id".to_owned())?;
        rt.block_on(async move {
            let mut guard = flow.write_half.lock().await;
            if let Some(mut writer) = guard.take() {
                let _ = writer.shutdown().await;
            }
            Ok(())
        })
    }

    /// Reads processed upstream/synthetic bytes destined for `NEAppProxyTCPFlow.write`.
    /// Never blocks concurrent `push_tcp_client_bytes` calls thanks to split `DuplexStream` halves.
    ///
    /// # Errors
    ///
    /// Returns an error string if the flow ID is unknown or read fails.
    pub fn read_tcp_server_bytes(&self, flow_id: u64, max_len: usize) -> Result<Vec<u8>, String> {
        match self.read_tcp_server_bytes_with_timeout(flow_id, max_len, 0)? {
            Some(bytes) => Ok(bytes),
            None => Ok(Vec::new()),
        }
    }

    /// Reads server bytes with an optional timeout (`timeout_ms == 0` waits until data, EOF, or
    /// close). Returns `Ok(None)` on timeout, `Ok(Some(empty))` on clean EOF, `Ok(Some(data))` on bytes.
    ///
    /// # Errors
    ///
    /// Returns an error string if the flow ID is unknown or read fails.
    pub fn read_tcp_server_bytes_with_timeout(
        &self,
        flow_id: u64,
        max_len: usize,
        timeout_ms: u32,
    ) -> Result<Option<Vec<u8>>, String> {
        let rt = self.runtime_ref()?;
        let flow = self
            .tcp_flows
            .lock()
            .get(&flow_id)
            .cloned()
            .ok_or_else(|| "unknown flow_id".to_owned())?;
        let cap = max_len.clamp(1, 64 * 1024);
        rt.block_on(async move {
            let mut close_rx = flow.close_rx.clone();
            if *close_rx.borrow() {
                return Ok(Some(Vec::new()));
            }
            let mut reader = flow.read_half.lock().await;
            if *close_rx.borrow() {
                return Ok(Some(Vec::new()));
            }
            let mut buf = vec![0u8; cap];
            if timeout_ms > 0 {
                let dur = Duration::from_millis(u64::from(timeout_ms));
                tokio::select! {
                    biased;
                    _ = close_rx.changed() => Ok(Some(Vec::new())),
                    timed = tokio::time::timeout(dur, reader.read(&mut buf)) => {
                        match timed {
                            Ok(Ok(n)) => {
                                buf.truncate(n);
                                Ok(Some(buf))
                            }
                            Ok(Err(e)) => Err(e.to_string()),
                            Err(_) => Ok(None),
                        }
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = close_rx.changed() => Ok(Some(Vec::new())),
                    res = reader.read(&mut buf) => {
                        let n = res.map_err(|e| e.to_string())?;
                        buf.truncate(n);
                        Ok(Some(buf))
                    }
                }
            }
        })
    }

    /// Closes and releases a bridged `NEAppProxyTCPFlow`, immediately waking any blocked reader or writer.
    pub fn close_tcp_flow(&self, flow_id: u64) {
        if let Some(flow) = self.tcp_flows.lock().remove(&flow_id) {
            let _ = flow.close_tx.send(true);
        }
    }

    /// Routes an incoming UDP datagram through `FlowGate`, preserving ALL buffered PQ QUIC Initial
    /// datagrams on BOTH `PassThroughReplay` (queued for Swift raw relay) AND `MitmHttp3` (replayed
    /// directly into a live `quinn` + `h3` MITM session backed by `ChannelUdpSocket`).
    pub fn route_udp_datagram_bridge(
        &self,
        raw_host: &str,
        dst_port: u16,
        payload: &[u8],
        app: &FlowAppMeta,
    ) -> UdpBridgeOutcome {
        match self
            .flow_gate
            .route_udp_endpoint(raw_host, dst_port, payload, app)
        {
            UdpDatagramAction::PassThroughRaw => UdpBridgeOutcome::PassThroughRaw,
            UdpDatagramAction::DispatchDnsInProcess => UdpBridgeOutcome::DispatchDnsInProcess,
            UdpDatagramAction::DropNullIp
            | UdpDatagramAction::DropBlocked
            | UdpDatagramAction::DropGquic => UdpBridgeOutcome::Drop,
            UdpDatagramAction::BufferQuicInitialMore => UdpBridgeOutcome::BufferQuicInitialMore,
            UdpDatagramAction::PassThroughReplay { buffered_datagrams } => {
                if buffered_datagrams.is_empty() {
                    return UdpBridgeOutcome::PassThroughRaw;
                }
                let replay_id = self.enqueue_udp_replay_datagrams(buffered_datagrams);
                UdpBridgeOutcome::PassThroughReplay { replay_id }
            }
            UdpDatagramAction::MitmHttp3 {
                sni,
                buffered_datagrams,
                ..
            } => {
                if !self.pipeline_ctx.tls.is_mitm_ready() {
                    // Fail-open cleanly when no ephemeral Intermediate CA is installed yet so
                    // buffered QUIC Initial datagrams are never dropped!
                    if buffered_datagrams.is_empty() {
                        return UdpBridgeOutcome::PassThroughRaw;
                    }
                    let replay_id = self.enqueue_udp_replay_datagrams(buffered_datagrams);
                    return UdpBridgeOutcome::PassThroughReplay { replay_id };
                }
                let Some(session_id) = self.spawn_h3_mitm_bridge_session(
                    raw_host,
                    dst_port,
                    sni,
                    buffered_datagrams,
                    app.bundle_id.clone(),
                ) else {
                    return UdpBridgeOutcome::PassThroughRaw;
                };
                UdpBridgeOutcome::MitmHttp3 { session_id }
            }
        }
    }

    fn enqueue_udp_replay_datagrams(&self, datagrams: Vec<Vec<u8>>) -> u64 {
        let replay_id = self.next_flow_id.fetch_add(1, Ordering::Relaxed);
        let mut queues = self.udp_replay_queues.lock();
        let mut order = self.udp_replay_order.lock();
        while queues.len() >= MAX_UDP_REPLAY_QUEUES {
            let Some(oldest) = order.pop_front() else {
                break;
            };
            queues.remove(&oldest);
        }
        queues.insert(replay_id, VecDeque::from(datagrams));
        order.push_back(replay_id);
        replay_id
    }

    /// Pops the next buffered QUIC Initial datagram for a `PassThroughReplay` queue.
    /// Automatically frees the queue once drained (returning `Ok(None)`).
    ///
    /// # Errors
    ///
    /// Returns an error if `replay_id` is unknown.
    pub fn pop_udp_replay_datagram(&self, replay_id: u64) -> Result<Option<Vec<u8>>, String> {
        let mut queues = self.udp_replay_queues.lock();
        let Some(queue) = queues.get_mut(&replay_id) else {
            return Err("unknown replay_id".to_owned());
        };
        let next = queue.pop_front();
        if queue.is_empty() {
            queues.remove(&replay_id);
            let mut order = self.udp_replay_order.lock();
            order.retain(|&id| id != replay_id);
        }
        Ok(next)
    }

    /// Spawns a live HTTP/3 MITM session backed by `ChannelUdpSocket`, immediately replaying
    /// `initial_datagrams` into `quinn`, and returns its `session_id`.
    pub fn spawn_h3_mitm_bridge_session(
        &self,
        raw_host: &str,
        dst_port: u16,
        sni: Option<String>,
        initial_datagrams: Vec<Vec<u8>>,
        app_name: Option<String>,
    ) -> Option<u64> {
        let target = parse_endpoint_target(raw_host)?;
        let (virtual_local, client_addr, effective_sni) = match &target {
            FlowTarget::Ip(IpAddr::V4(v4)) => (
                SocketAddr::new(IpAddr::V4(*v4), dst_port),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40_000),
                sni.unwrap_or_else(|| v4.to_string()),
            ),
            FlowTarget::Ip(IpAddr::V6(v6)) => (
                SocketAddr::new(IpAddr::V6(*v6), dst_port),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 40_000),
                sni.unwrap_or_else(|| v6.to_string()),
            ),
            FlowTarget::Domain(dom) => (
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), dst_port),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40_000),
                sni.unwrap_or_else(|| dom.clone()),
            ),
        };

        let (chan_sock, peer_handle) = ChannelUdpSocket::pair(virtual_local);
        let (writer, reader) = peer_handle.split();
        for dgram in initial_datagrams {
            writer.push_from_client(client_addr, dgram);
        }

        let session_id = self.next_flow_id.fetch_add(1, Ordering::Relaxed);
        let (close_tx, close_rx) = watch::channel(false);
        let session = Arc::new(ActiveH3Session {
            client_addr,
            writer,
            reader: tokio::sync::Mutex::new(reader),
            close_tx: close_tx.clone(),
            close_rx,
            task: Mutex::new(None),
        });
        self.h3_sessions.lock().insert(session_id, Arc::clone(&session));

        let rt = self.runtime.as_ref()?;
        let ctx = Arc::clone(&self.pipeline_ctx);
        let handle = rt.spawn(async move {
            let upstream_addr = match target {
                FlowTarget::Ip(ip) => SocketAddr::new(ip, dst_port),
                FlowTarget::Domain(dom) => {
                    match tokio::net::lookup_host((dom.as_str(), dst_port)).await {
                        Ok(mut addrs) => match addrs.next() {
                            Some(addr) => addr,
                            None => {
                                let _ = close_tx.send(true);
                                return;
                            }
                        },
                        Err(_) => {
                            let _ = close_tx.send(true);
                            return;
                        }
                    }
                }
            };
            let _ = run_h3_mitm_session(
                &effective_sni,
                upstream_addr,
                chan_sock,
                Arc::clone(&ctx.tls),
                Arc::clone(&ctx.resolver),
                Arc::clone(&ctx.filters),
                app_name,
            )
            .await;
            let _ = close_tx.send(true);
        });
        *session.task.lock() = Some(handle);
        Some(session_id)
    }

    /// Pushes a subsequent client QUIC datagram into an active HTTP/3 MITM session.
    ///
    /// # Errors
    ///
    /// Returns an error string if `session_id` is unknown.
    pub fn push_h3_client_datagram(&self, session_id: u64, payload: &[u8]) -> Result<(), String> {
        let session = self
            .h3_sessions
            .lock()
            .get(&session_id)
            .cloned()
            .ok_or_else(|| "unknown h3 session_id".to_owned())?;
        if *session.close_rx.borrow() {
            return Err("h3 session closed".to_owned());
        }
        session
            .writer
            .push_from_client(session.client_addr, payload.to_vec());
        Ok(())
    }

    /// Reads the next outbound QUIC datagram generated by `quinn` for the client.
    /// Returns `Ok(None)` on timeout, `Ok(Some(empty))` on session close/EOF, `Ok(Some(bytes))` on packet.
    ///
    /// # Errors
    ///
    /// Returns an error string if `session_id` is unknown.
    pub fn read_h3_server_datagram(
        &self,
        session_id: u64,
        timeout_ms: u32,
    ) -> Result<Option<Vec<u8>>, String> {
        let rt = self.runtime_ref()?;
        let session = self
            .h3_sessions
            .lock()
            .get(&session_id)
            .cloned()
            .ok_or_else(|| "unknown h3 session_id".to_owned())?;
        rt.block_on(async move {
            let mut close_rx = session.close_rx.clone();
            if *close_rx.borrow() {
                return Ok(Some(Vec::new()));
            }
            let mut reader = session.reader.lock().await;
            if *close_rx.borrow() {
                return Ok(Some(Vec::new()));
            }
            if timeout_ms > 0 {
                let dur = Duration::from_millis(u64::from(timeout_ms));
                tokio::select! {
                    biased;
                    _ = close_rx.changed() => Ok(Some(Vec::new())),
                    timed = tokio::time::timeout(dur, reader.recv_for_client()) => {
                        match timed {
                            Ok(Some((_dst, pkt))) => Ok(Some(pkt.to_vec())),
                            Ok(None) => Ok(Some(Vec::new())),
                            Err(_) => Ok(None),
                        }
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = close_rx.changed() => Ok(Some(Vec::new())),
                    pkt_opt = reader.recv_for_client() => {
                        Ok(Some(pkt_opt.map_or_else(Vec::new, |(_dst, pkt)| pkt.to_vec())))
                    }
                }
            }
        })
    }

    /// Closes an active HTTP/3 MITM session, waking blocked readers and aborting its background task.
    pub fn close_h3_session(&self, session_id: u64) {
        if let Some(session) = self.h3_sessions.lock().remove(&session_id) {
            session.writer.close_client();
            let _ = session.close_tx.send(true);
            if let Some(task) = session.task.lock().take() {
                task.abort();
            }
        }
    }

    fn close_all_h3_sessions(&self) {
        let drained: Vec<Arc<ActiveH3Session>> = {
            let mut guard = self.h3_sessions.lock();
            guard.drain().map(|(_, s)| s).collect()
        };
        for session in drained {
            session.writer.close_client();
            let _ = session.close_tx.send(true);
            if let Some(task) = session.task.lock().take() {
                task.abort();
            }
        }
    }
}

fn install_snapshot_into_engines(
    flow_gate: &FlowGate,
    pipeline_ctx: &PipelineContext,
    snap: Arc<OwnedSnapshot>,
) -> Result<(), String> {
    let (sub_rules, user_rules) = snap.reconstruct_rule_texts();
    let mut fb = FilterEngineBuilder::new();
    if !sub_rules.is_empty() {
        fb.add_subscription_list("snapshot", &sub_rules);
    }
    if !user_rules.is_empty() {
        fb.add_user_rules(&user_rules);
    }
    let filter_engine = fb.build().map_err(|e| e.to_string())?;
    let http_index = HttpRuleIndex::from_sources([
        ("snapshot", sub_rules.as_str()),
        ("user-rules", user_rules.as_str()),
    ]);
    let network_engine = Arc::new(http_index.network_engine().clone());

    pipeline_ctx.resolver.replace_engine(Arc::new(filter_engine));
    pipeline_ctx.resolver.set_network_rules(Some(network_engine));
    pipeline_ctx.filters.set_rules(Arc::new(http_index));
    flow_gate.set_snapshot(snap);
    Ok(())
}

fn parse_ip_strip_zone(raw: &str) -> Option<IpAddr> {
    let trimmed = raw
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw.trim());
    let clean = if trimmed.contains(':') {
        trimmed.split('%').next().unwrap_or(trimmed)
    } else {
        trimmed
    };
    clean.parse::<IpAddr>().ok()
}

fn build_upstream_from_spec(
    raw: &str,
    bootstrap_ips: &[IpAddr],
    system_dns_servers: &[IpAddr],
) -> Option<(String, Arc<dyn UpstreamTransport>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(preset) = upstream_preset_by_id(trimmed) {
        let proto = preset.to_protocol();
        if proto.is_supported_in_this_build() {
            return Some((
                preset.name.to_owned(),
                Arc::new(NetworkUpstream::new(proto)),
            ));
        }
    }
    let ips_for_spec = if trimmed.eq_ignore_ascii_case("system")
        || trimmed.eq_ignore_ascii_case("system-default")
    {
        if system_dns_servers.is_empty() {
            bootstrap_ips
        } else {
            system_dns_servers
        }
    } else {
        bootstrap_ips
    };
    if let Ok(proto) = parse_upstream_uri(trimmed, ips_for_spec)
        && proto.is_supported_in_this_build()
    {
        let label = format!("{} ({trimmed})", proto.badge());
        return Some((label, Arc::new(NetworkUpstream::new(proto))));
    }
    None
}

fn sync_resolver_upstream_from_config(
    resolver: &DnsResolver,
    cfg: &ServiceConfig,
    system_dns_servers: &[IpAddr],
) {
    let bootstrap_ips: Vec<IpAddr> = cfg
        .dns
        .bootstrap_ips
        .iter()
        .filter_map(|s| parse_ip_strip_zone(s))
        .collect();

    let mut primary_labels = Vec::new();
    let mut primaries: Vec<Arc<dyn UpstreamTransport>> = Vec::new();
    for spec in &cfg.dns.upstreams {
        if let Some((label, transport)) =
            build_upstream_from_spec(spec, &bootstrap_ips, system_dns_servers)
        {
            primary_labels.push(label);
            primaries.push(transport);
        }
    }

    let mut fallbacks: Vec<Arc<dyn UpstreamTransport>> = Vec::new();
    for spec in &cfg.dns.fallback_upstreams {
        if let Some((_, transport)) =
            build_upstream_from_spec(spec, &bootstrap_ips, system_dns_servers)
        {
            fallbacks.push(transport);
        }
    }

    if !primaries.is_empty() {
        let combined_label = primary_labels.join(", ");
        let primary_transport: Arc<dyn UpstreamTransport> =
            if primaries.len() == 1 && (!cfg.dns.fallback_on_upstream_failure || fallbacks.is_empty())
            {
                Arc::clone(&primaries[0])
            } else {
                let strategy = if cfg.dns.parallel_upstream_queries {
                    UpstreamStrategy::ParallelRace
                } else {
                    UpstreamStrategy::Sequential
                };
                let fb_for_multi = if cfg.dns.fallback_on_upstream_failure {
                    fallbacks.clone()
                } else {
                    Vec::new()
                };
                Arc::new(MultiUpstream::new(
                    primaries,
                    fb_for_multi,
                    strategy,
                    cfg.dns.fallback_on_upstream_failure,
                ))
            };
        resolver.replace_upstream(combined_label, primary_transport);
    }

    let fallback_transport: Option<Arc<dyn UpstreamTransport>> = match fallbacks.len() {
        0 => None,
        1 => Some(Arc::clone(&fallbacks[0])),
        _ => Some(Arc::new(MultiUpstream::new(
            fallbacks,
            Vec::new(),
            UpstreamStrategy::Sequential,
            false,
        ))),
    };
    resolver.set_fallback_upstream(fallback_transport);
}

// ---------------------------------------------------------------------------
// C-ABI Exports (panic-safe via `catch_unwind`, null-safe pointers)
// ---------------------------------------------------------------------------

unsafe fn cstr_to_opt_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `ptr` is either null or a valid NUL-terminated UTF-8 C string
    // alive for the duration of the FFI call.
    unsafe { CStr::from_ptr(ptr) }.to_str().ok()
}

fn string_to_c_ptr(s: String) -> *mut c_char {
    CString::new(s).map_or(std::ptr::null_mut(), CString::into_raw)
}

/// Boots a new [`NetExtEngine`] rooted at `container_dir_utf8` and returns an opaque handle.
///
/// # Safety
///
/// `container_dir_utf8` must be a valid NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_netext_create(
    container_dir_utf8: *const c_char,
) -> *mut NetExtEngine {
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Validated by caller contract (`cstr_to_opt_str` handles null safely).
        let Some(dir) = (unsafe { cstr_to_opt_str(container_dir_utf8) }) else {
            return std::ptr::null_mut();
        };
        match NetExtEngine::boot(dir) {
            Ok(engine) => Box::into_raw(Box::new(engine)),
            Err(_) => std::ptr::null_mut(),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Destroys a [`NetExtEngine`] allocated by [`adshield_netext_create`].
///
/// # Safety
///
/// `handle` must be null or a valid pointer previously returned by `adshield_netext_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_netext_destroy(handle: *mut NetExtEngine) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !handle.is_null() {
            // SAFETY: Pointer was created via `Box::into_raw` in `adshield_netext_create`.
            drop(unsafe { Box::from_raw(handle) });
        }
    }));
}

/// Frees a C string returned by any `adshield_netext_*` function.
///
/// # Safety
///
/// `ptr` must be null or a pointer returned by `adshield_netext_*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_netext_string_free(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !ptr.is_null() {
            // SAFETY: Pointer was created via `CString::into_raw`.
            drop(unsafe { CString::from_raw(ptr) });
        }
    }));
}

/// Applies JSON-encoded `ServiceConfig` + `HostNetworkContext` and returns a JSON-encoded
/// `ReconfigPlan` (caller must free with `adshield_netext_string_free`).
///
/// # Safety
///
/// `handle` must be valid; `cfg_json` and `host_ctx_json` must be NUL-terminated UTF-8 strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_netext_apply_config_json(
    handle: *const NetExtEngine,
    cfg_json: *const c_char,
    host_ctx_json: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return std::ptr::null_mut();
        }
        // SAFETY: `handle` is non-null and alive during this call.
        let engine = unsafe { &*handle };
        // SAFETY: `cstr_to_opt_str` checks null pointers.
        let Some(cfg_str) = (unsafe { cstr_to_opt_str(cfg_json) }) else {
            return std::ptr::null_mut();
        };
        let Ok(cfg) = serde_json::from_str::<ServiceConfig>(cfg_str) else {
            return std::ptr::null_mut();
        };
        // SAFETY: `cstr_to_opt_str` checks null pointers.
        let host_ctx = unsafe { cstr_to_opt_str(host_ctx_json) }
            .and_then(|s| serde_json::from_str::<HostNetworkContextJson>(s).ok())
            .map(HostNetworkContextJson::into_context)
            .unwrap_or_default();

        match engine.apply_config(cfg, &host_ctx) {
            Ok(plan) => serde_json::to_string(&plan)
                .map(string_to_c_ptr)
                .unwrap_or(std::ptr::null_mut()),
            Err(_) => std::ptr::null_mut(),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Recomputes A/B/C NE network rules on dynamic OS network changes (`SCDynamicStore`) and returns
/// a JSON-encoded `ComputedNeRuleSet` (caller must free with `adshield_netext_string_free`).
///
/// # Safety
///
/// `handle` must be valid; `host_ctx_json` must be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_netext_compute_ne_rules_json(
    handle: *const NetExtEngine,
    host_ctx_json: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return std::ptr::null_mut();
        }
        // SAFETY: `handle` is non-null and alive during this call.
        let engine = unsafe { &*handle };
        // SAFETY: `cstr_to_opt_str` checks null pointers.
        let host_ctx = unsafe { cstr_to_opt_str(host_ctx_json) }
            .and_then(|s| serde_json::from_str::<HostNetworkContextJson>(s).ok())
            .map(HostNetworkContextJson::into_context)
            .unwrap_or_default();
        let rules = engine.compute_ne_rules_for_network_change(&host_ctx);
        serde_json::to_string(&rules)
            .map(string_to_c_ptr)
            .unwrap_or(std::ptr::null_mut())
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[derive(serde::Deserialize)]
struct HostNetworkContextJson {
    #[serde(default)]
    system_dns_servers: Vec<String>,
    #[serde(default)]
    active_lan_subnets: Vec<String>,
    #[serde(default)]
    detected_system_proxies: Vec<String>,
}

impl HostNetworkContextJson {
    fn into_context(self) -> HostNetworkContext {
        HostNetworkContext {
            system_dns_servers: self
                .system_dns_servers
                .iter()
                .filter_map(|s| parse_ip_strip_zone(s))
                .collect(),
            active_lan_subnets: self
                .active_lan_subnets
                .iter()
                .filter_map(|s| s.parse().ok())
                .collect(),
            detected_system_proxies: self
                .detected_system_proxies
                .iter()
                .filter_map(|s| s.parse().ok())
                .collect(),
        }
    }
}

/// Validates and hot-reloads a staged `ADSHSNAP` file (`0` = ok, `-1` = invalid/error).
///
/// # Safety
///
/// `handle` and `staged_path_utf8` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_netext_reload_snapshot(
    handle: *const NetExtEngine,
    staged_path_utf8: *const c_char,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return -1;
        }
        // SAFETY: Validated non-null above.
        let engine = unsafe { &*handle };
        // SAFETY: `cstr_to_opt_str` checks null.
        let Some(path_str) = (unsafe { cstr_to_opt_str(staged_path_utf8) }) else {
            return -1;
        };
        match engine.reload_staged_snapshot(std::path::Path::new(path_str)) {
            Ok(_) => 0,
            Err(_) => -1,
        }
    }))
    .unwrap_or(-1)
}

/// Installs an ephemeral in-memory Intermediate CA received from `adshield-helper` over XPC.
/// Returns `0` on success, `-1` on invalid arguments or malformed key/cert material.
///
/// # Safety
///
/// All pointer/length pairs must reference valid readable byte slices for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_netext_install_intermediate_ca(
    handle: *const NetExtEngine,
    intermediate_der_ptr: *const u8,
    intermediate_der_len: usize,
    root_der_ptr: *const u8,
    root_der_len: usize,
    key_pkcs8_der_ptr: *const u8,
    key_pkcs8_der_len: usize,
    ttl_secs: u64,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null()
            || intermediate_der_ptr.is_null()
            || intermediate_der_len == 0
            || root_der_ptr.is_null()
            || root_der_len == 0
            || key_pkcs8_der_ptr.is_null()
            || key_pkcs8_der_len == 0
        {
            return -1;
        }
        // SAFETY: Validated non-null handle.
        let engine = unsafe { &*handle };
        // SAFETY: Caller guarantees each buffer is valid for its byte length.
        let inter = unsafe { std::slice::from_raw_parts(intermediate_der_ptr, intermediate_der_len) }
            .to_vec();
        // SAFETY: Caller guarantees each buffer is valid for its byte length.
        let root = unsafe { std::slice::from_raw_parts(root_der_ptr, root_der_len) }.to_vec();
        // SAFETY: Caller guarantees each buffer is valid for its byte length.
        let key = Zeroizing::new(
            unsafe { std::slice::from_raw_parts(key_pkcs8_der_ptr, key_pkcs8_der_len) }.to_vec(),
        );
        match engine.install_intermediate_ca(inter, root, key, ttl_secs) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }))
    .unwrap_or(-1)
}

/// Synchronous Three-Gate evaluation called from Swift `NETransparentProxyProvider.handleNewFlow`.
/// Supports IPv4, IPv6, zone-scoped IPv6 (`fe80::1%en0`), and domain hostnames (`URLSession`).
///
/// Returns `FlowGateDecision as i32` (`0=Bypass`, `1=Dns`, `2=Proxy`, `3=BlockReset`, `4=NullIpReset`).
///
/// # Safety
///
/// All non-null string pointers must be valid NUL-terminated UTF-8 strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_netext_evaluate_tcp_flow(
    handle: *const NetExtEngine,
    dst_ip_utf8: *const c_char,
    dst_port: u16,
    bundle_id_utf8: *const c_char,
    exec_path_utf8: *const c_char,
    pid: i32,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return FlowGateDecision::BypassNative as c_int;
        }
        // SAFETY: Non-null handle.
        let engine = unsafe { &*handle };
        // SAFETY: Null-checked helper.
        let Some(host_str) = (unsafe { cstr_to_opt_str(dst_ip_utf8) }) else {
            return FlowGateDecision::BypassNative as c_int;
        };
        // SAFETY: `cstr_to_opt_str` handles null pointers and caller guarantees valid UTF-8 C strings.
        let bundle_id = unsafe { cstr_to_opt_str(bundle_id_utf8) }.map(str::to_owned);
        // SAFETY: `cstr_to_opt_str` handles null pointers and caller guarantees valid UTF-8 C strings.
        let executable_path = unsafe { cstr_to_opt_str(exec_path_utf8) }.map(str::to_owned);
        let app = FlowAppMeta {
            bundle_id,
            executable_path,
            pid: (pid > 0).then_some(pid),
        };
        engine
            .flow_gate
            .evaluate_tcp_endpoint(host_str, dst_port, &app) as c_int
    }))
    .unwrap_or(FlowGateDecision::BypassNative as c_int)
}

/// Opens a virtual TCP flow into `adshield-proxy`'s `Peel -> Filter -> Wrap` pipeline.
/// Returns a non-zero `flow_id` on success, or `0` on invalid arguments.
///
/// # Safety
///
/// `handle` must be valid; `dst_host_utf8` and `app_name_utf8` must be valid NUL-terminated UTF-8 (or null).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_netext_open_tcp_flow(
    handle: *const NetExtEngine,
    dst_host_utf8: *const c_char,
    dst_port: u16,
    app_name_utf8: *const c_char,
) -> u64 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return 0;
        }
        // SAFETY: Validated non-null handle.
        let engine = unsafe { &*handle };
        // SAFETY: Null-checked helper.
        let Some(host) = (unsafe { cstr_to_opt_str(dst_host_utf8) }) else {
            return 0;
        };
        // SAFETY: Null-checked helper.
        let app_name = unsafe { cstr_to_opt_str(app_name_utf8) }.map(str::to_owned);
        engine.open_tcp_flow(host.to_owned(), dst_port, app_name)
    }))
    .unwrap_or(0)
}

/// Pushes client bytes into an open TCP flow (`0` = ok, `-1` = error/closed).
/// Passing `data_ptr == NULL` or `data_len == 0` performs a clean client half-close (FIN).
///
/// # Safety
///
/// `data_ptr` must be valid for `data_len` bytes when `data_len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_netext_push_tcp_client_bytes(
    handle: *const NetExtEngine,
    flow_id: u64,
    data_ptr: *const u8,
    data_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || flow_id == 0 {
            return -1;
        }
        // SAFETY: Validated non-null handle.
        let engine = unsafe { &*handle };
        if data_ptr.is_null() || data_len == 0 {
            return match engine.finish_tcp_client_write(flow_id) {
                Ok(()) => 0,
                Err(_) => -1,
            };
        }
        // SAFETY: Caller guarantees `data_ptr` is valid for `data_len` bytes.
        let slice = unsafe { std::slice::from_raw_parts(data_ptr, data_len) };
        match engine.push_tcp_client_bytes(flow_id, slice) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }))
    .unwrap_or(-1)
}

/// Signals client half-close (FIN) on an open TCP flow (`0` = ok, `-1` = error).
///
/// # Safety
///
/// `handle` must be a valid pointer to [`NetExtEngine`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_netext_finish_tcp_client_write(
    handle: *const NetExtEngine,
    flow_id: u64,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || flow_id == 0 {
            return -1;
        }
        // SAFETY: Validated non-null handle.
        let engine = unsafe { &*handle };
        match engine.finish_tcp_client_write(flow_id) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }))
    .unwrap_or(-1)
}

/// Reads processed server/proxy bytes destined for `NEAppProxyTCPFlow.write`.
///
/// Returns:
/// - `> 0`: byte count copied into `out_buf`
/// - `0` (`ADSHIELD_IO_EOF`): clean EOF
/// - `-1` (`ADSHIELD_IO_ERR`): error or unknown `flow_id`
/// - `-2` (`ADSHIELD_IO_TIMEOUT`): timed out after `timeout_ms` (retryable)
///
/// # Safety
///
/// `out_buf` must be writable for at least `out_cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_netext_read_tcp_server_bytes(
    handle: *const NetExtEngine,
    flow_id: u64,
    out_buf: *mut u8,
    out_cap: usize,
    timeout_ms: u32,
) -> i64 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || flow_id == 0 || out_buf.is_null() || out_cap == 0 {
            return ADSHIELD_IO_ERR;
        }
        // SAFETY: Validated non-null handle.
        let engine = unsafe { &*handle };
        match engine.read_tcp_server_bytes_with_timeout(flow_id, out_cap, timeout_ms) {
            Ok(None) => ADSHIELD_IO_TIMEOUT,
            Ok(Some(bytes)) if bytes.is_empty() => ADSHIELD_IO_EOF,
            Ok(Some(bytes)) => {
                let n = bytes.len().min(out_cap);
                // SAFETY: `out_buf` is valid for `out_cap >= n` writable bytes.
                unsafe {
                    std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf, n);
                }
                i64::try_from(n).unwrap_or(ADSHIELD_IO_ERR)
            }
            Err(_) => ADSHIELD_IO_ERR,
        }
    }))
    .unwrap_or(ADSHIELD_IO_ERR)
}

/// Closes and releases a bridged TCP flow, unblocking any waiting reader/writer.
///
/// # Safety
///
/// `handle` must be null or a valid pointer to [`NetExtEngine`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_netext_close_tcp_flow(
    handle: *const NetExtEngine,
    flow_id: u64,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !handle.is_null() && flow_id != 0 {
            // SAFETY: Validated non-null handle.
            let engine = unsafe { &*handle };
            engine.close_tcp_flow(flow_id);
        }
    }));
}

/// Synchronous per-datagram UDP routing classification called from Swift `handleNewUDPFlow`.
/// Supports IPv4, IPv6, zone-scoped IPv6 (`fe80::1%en0`), and domain hostnames.
///
/// Prefer [`adshield_netext_route_udp_datagram`] in the full data plane to preserve buffered
/// PQ QUIC Initial datagrams and obtain H3 MITM session handles.
///
/// # Safety
///
/// `payload_ptr` must be valid for `payload_len` bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_netext_classify_udp_datagram(
    handle: *const NetExtEngine,
    dst_ip_utf8: *const c_char,
    dst_port: u16,
    payload_ptr: *const u8,
    payload_len: usize,
    bundle_id_utf8: *const c_char,
    exec_path_utf8: *const c_char,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return ADSHIELD_UDP_PASSTHROUGH_RAW;
        }
        // SAFETY: Validated non-null handle.
        let engine = unsafe { &*handle };
        // SAFETY: Null-checked helper.
        let Some(host_str) = (unsafe { cstr_to_opt_str(dst_ip_utf8) }) else {
            return ADSHIELD_UDP_PASSTHROUGH_RAW;
        };
        let payload = if payload_ptr.is_null() || payload_len == 0 {
            &[][..]
        } else {
            // SAFETY: Caller guarantees `payload_ptr` is valid for `payload_len` bytes.
            unsafe { std::slice::from_raw_parts(payload_ptr, payload_len.min(65535)) }
        };
        // SAFETY: `cstr_to_opt_str` handles null pointers and caller guarantees valid UTF-8 C strings.
        let bundle_id = unsafe { cstr_to_opt_str(bundle_id_utf8) }.map(str::to_owned);
        // SAFETY: `cstr_to_opt_str` handles null pointers and caller guarantees valid UTF-8 C strings.
        let executable_path = unsafe { cstr_to_opt_str(exec_path_utf8) }.map(str::to_owned);
        let app = FlowAppMeta {
            bundle_id,
            executable_path,
            pid: None,
        };
        match engine
            .flow_gate
            .route_udp_endpoint(host_str, dst_port, payload, &app)
        {
            UdpDatagramAction::PassThroughRaw | UdpDatagramAction::PassThroughReplay { .. } => {
                ADSHIELD_UDP_PASSTHROUGH_RAW
            }
            UdpDatagramAction::DispatchDnsInProcess => ADSHIELD_UDP_DISPATCH_DNS,
            UdpDatagramAction::DropNullIp
            | UdpDatagramAction::DropBlocked
            | UdpDatagramAction::DropGquic => ADSHIELD_UDP_DROP,
            UdpDatagramAction::BufferQuicInitialMore => ADSHIELD_UDP_BUFFER_QUIC_MORE,
            UdpDatagramAction::MitmHttp3 { .. } => ADSHIELD_UDP_MITM_HTTP3,
        }
    }))
    .unwrap_or(ADSHIELD_UDP_PASSTHROUGH_RAW)
}

/// Full stateful UDP/QUIC/H3 datagram router preserving ALL buffered PQ QUIC Initial datagrams.
///
/// When returning `ADSHIELD_UDP_MITM_HTTP3` (`4`), `*out_session_id` receives the active H3 MITM
/// session handle (with all buffered QUIC Initial packets already replayed into `quinn`).
/// When returning `ADSHIELD_UDP_PASSTHROUGH_REPLAY` (`5`), `*out_session_id` receives a replay
/// queue handle to drain with [`adshield_netext_pop_udp_replay_datagram`].
///
/// # Safety
///
/// `payload_ptr` must be valid for `payload_len` bytes when non-null; `out_session_id` must be
/// null or a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_netext_route_udp_datagram(
    handle: *const NetExtEngine,
    dst_host_utf8: *const c_char,
    dst_port: u16,
    payload_ptr: *const u8,
    payload_len: usize,
    bundle_id_utf8: *const c_char,
    exec_path_utf8: *const c_char,
    out_session_id: *mut u64,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if !out_session_id.is_null() {
            // SAFETY: Caller guarantees `out_session_id` is writable when non-null.
            unsafe {
                *out_session_id = 0;
            }
        }
        if handle.is_null() {
            return ADSHIELD_UDP_PASSTHROUGH_RAW;
        }
        // SAFETY: Validated non-null handle.
        let engine = unsafe { &*handle };
        // SAFETY: Null-checked helper.
        let Some(host_str) = (unsafe { cstr_to_opt_str(dst_host_utf8) }) else {
            return ADSHIELD_UDP_PASSTHROUGH_RAW;
        };
        let payload = if payload_ptr.is_null() || payload_len == 0 {
            &[][..]
        } else {
            // SAFETY: Caller guarantees `payload_ptr` is valid for `payload_len` bytes.
            unsafe { std::slice::from_raw_parts(payload_ptr, payload_len.min(65535)) }
        };
        // SAFETY: `cstr_to_opt_str` handles null pointers.
        let bundle_id = unsafe { cstr_to_opt_str(bundle_id_utf8) }.map(str::to_owned);
        // SAFETY: `cstr_to_opt_str` handles null pointers.
        let executable_path = unsafe { cstr_to_opt_str(exec_path_utf8) }.map(str::to_owned);
        let app = FlowAppMeta {
            bundle_id,
            executable_path,
            pid: None,
        };
        let (code, id) = engine
            .route_udp_datagram_bridge(host_str, dst_port, payload, &app)
            .to_c_code_and_id();
        if !out_session_id.is_null() {
            // SAFETY: Caller guarantees `out_session_id` is writable when non-null.
            unsafe {
                *out_session_id = id;
            }
        }
        code
    }))
    .unwrap_or(ADSHIELD_UDP_PASSTHROUGH_RAW)
}

/// Pops the next buffered datagram from a `ADSHIELD_UDP_PASSTHROUGH_REPLAY` queue.
/// Returns `> 0` (bytes copied), `0` when drained, or `-1` on error/insufficient buffer.
///
/// # Safety
///
/// `out_buf` must be writable for at least `out_cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_netext_pop_udp_replay_datagram(
    handle: *const NetExtEngine,
    replay_id: u64,
    out_buf: *mut u8,
    out_cap: usize,
) -> i64 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || replay_id == 0 || out_buf.is_null() || out_cap == 0 {
            return ADSHIELD_IO_ERR;
        }
        // SAFETY: Validated non-null handle.
        let engine = unsafe { &*handle };
        match engine.pop_udp_replay_datagram(replay_id) {
            Ok(Some(pkt)) => {
                if pkt.len() > out_cap {
                    return ADSHIELD_IO_ERR;
                }
                // SAFETY: `out_buf` is valid for `out_cap >= pkt.len()` writable bytes.
                unsafe {
                    std::ptr::copy_nonoverlapping(pkt.as_ptr(), out_buf, pkt.len());
                }
                i64::try_from(pkt.len()).unwrap_or(ADSHIELD_IO_ERR)
            }
            Ok(None) => ADSHIELD_IO_EOF,
            Err(_) => ADSHIELD_IO_EOF,
        }
    }))
    .unwrap_or(ADSHIELD_IO_ERR)
}

/// Pushes a subsequent client QUIC datagram into an active HTTP/3 MITM session (`0` = ok, `-1` = error).
///
/// # Safety
///
/// `payload_ptr` must be valid for `payload_len` bytes when `payload_len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_netext_push_h3_client_datagram(
    handle: *const NetExtEngine,
    session_id: u64,
    payload_ptr: *const u8,
    payload_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || session_id == 0 || payload_ptr.is_null() || payload_len == 0 {
            return -1;
        }
        // SAFETY: Validated non-null handle.
        let engine = unsafe { &*handle };
        // SAFETY: Caller guarantees `payload_ptr` is valid for `payload_len` bytes.
        let payload = unsafe { std::slice::from_raw_parts(payload_ptr, payload_len.min(65535)) };
        match engine.push_h3_client_datagram(session_id, payload) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }))
    .unwrap_or(-1)
}

/// Reads the next outbound QUIC datagram produced by `quinn` for the client.
/// Returns `> 0` (bytes copied), `0` (`ADSHIELD_IO_EOF`), `-1` (`ADSHIELD_IO_ERR`), or `-2` (`ADSHIELD_IO_TIMEOUT`).
///
/// # Safety
///
/// `out_buf` must be writable for at least `out_cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_netext_read_h3_server_datagram(
    handle: *const NetExtEngine,
    session_id: u64,
    out_buf: *mut u8,
    out_cap: usize,
    timeout_ms: u32,
) -> i64 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || session_id == 0 || out_buf.is_null() || out_cap == 0 {
            return ADSHIELD_IO_ERR;
        }
        // SAFETY: Validated non-null handle.
        let engine = unsafe { &*handle };
        match engine.read_h3_server_datagram(session_id, timeout_ms) {
            Ok(None) => ADSHIELD_IO_TIMEOUT,
            Ok(Some(pkt)) if pkt.is_empty() => ADSHIELD_IO_EOF,
            Ok(Some(pkt)) => {
                if pkt.len() > out_cap {
                    return ADSHIELD_IO_ERR;
                }
                // SAFETY: `out_buf` is valid for `out_cap >= pkt.len()` writable bytes.
                unsafe {
                    std::ptr::copy_nonoverlapping(pkt.as_ptr(), out_buf, pkt.len());
                }
                i64::try_from(pkt.len()).unwrap_or(ADSHIELD_IO_ERR)
            }
            Err(_) => ADSHIELD_IO_ERR,
        }
    }))
    .unwrap_or(ADSHIELD_IO_ERR)
}

/// Closes an active HTTP/3 MITM session and wakes any blocked reader.
///
/// # Safety
///
/// `handle` must be null or a valid pointer to [`NetExtEngine`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_netext_close_h3_session(
    handle: *const NetExtEngine,
    session_id: u64,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !handle.is_null() && session_id != 0 {
            // SAFETY: Validated non-null handle.
            let engine = unsafe { &*handle };
            engine.close_h3_session(session_id);
        }
    }));
}

/// Resolves a wire-format DNS query directly in-process (zero loopback socket).
/// Returns `0` on success (`*out_written` populated), `-1` on error or insufficient buffer.
///
/// # Safety
///
/// `query_ptr` must be valid for `query_len` bytes; `out_buf` valid for `out_cap` bytes;
/// `out_written` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_netext_resolve_dns_wire(
    handle: *const NetExtEngine,
    query_ptr: *const u8,
    query_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
    out_written: *mut usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null()
            || query_ptr.is_null()
            || out_buf.is_null()
            || out_written.is_null()
            || query_len < 12
        {
            return -1;
        }
        // SAFETY: Validated non-null pointers and lengths.
        let engine = unsafe { &*handle };
        // SAFETY: Caller guarantees `query_ptr` valid for `query_len` bytes.
        let query = unsafe { std::slice::from_raw_parts(query_ptr, query_len.min(65535)) };
        let Ok(reply) = engine.resolve_dns_wire_sync(query) else {
            return -1;
        };
        if reply.len() > out_cap {
            return -1;
        }
        // SAFETY: `out_buf` is valid for `out_cap >= reply.len()` bytes; `out_written` is non-null.
        unsafe {
            std::ptr::copy_nonoverlapping(reply.as_ptr(), out_buf, reply.len());
            *out_written = reply.len();
        }
        0
    }))
    .unwrap_or(-1)
}
