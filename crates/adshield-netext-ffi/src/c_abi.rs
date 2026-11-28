//! C-ABI boundary (`extern "C"`) and Tokio-backed `NetExtEngine` linking Swift's
//! `NETransparentProxyProvider` into the Rust `FlowGate`, immutable container `mmap`
//! snapshot manager, in-process `DnsResolver`, and `adshield-proxy` `Peel -> Filter -> Wrap`
//! pipeline with bounded 256 KiB per-flow backpressure credit windows.

use std::{
    collections::HashMap,
    ffi::{CStr, CString, c_char, c_int},
    net::IpAddr,
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use adshield_dns::{DnsResolver, ResolverConfig};
use adshield_filter::FilterEngine;
use adshield_proto::ServiceConfig;
use adshield_proxy::{
    FilterPipeline, HostNetworkContext, HttpRuleIndex, OutboundDialPolicy, OutboundDialer,
    PipelineContext, serve_client_stream,
};
use adshield_tls::{IntermediateCaMaterial, TlsMitmEngine};
use parking_lot::Mutex;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    runtime::Runtime,
};
use zeroize::Zeroizing;

use crate::{
    flow_gate::{FlowAppMeta, FlowGate, FlowGateDecision, UdpDatagramAction},
    reconfig::{ReconfigPlan, ReconfigStateMachine},
    snapshot_container::SnapshotContainer,
};

/// Bounded 256 KiB credit window per TCP flow bridging Swift `NEAppProxyTCPFlow` into Rust
/// (prevents high-speed download OOM inside the SysExt sandbox).
pub const TCP_FLOW_BRIDGE_WINDOW_BYTES: usize = 256 * 1024;

/// Active Rust-side state for one `NEAppProxyTCPFlow` connected via a bounded `DuplexStream`.
struct ActiveTcpFlow {
    swift_side: tokio::sync::Mutex<DuplexStream>,
}

/// Complete Rust runtime owned by the macOS `NETransparentProxyProvider` process.
pub struct NetExtEngine {
    runtime: Runtime,
    container: SnapshotContainer,
    flow_gate: Arc<FlowGate>,
    reconfig: Arc<ReconfigStateMachine>,
    pipeline_ctx: Arc<PipelineContext>,
    tcp_flows: Mutex<HashMap<u64, Arc<ActiveTcpFlow>>>,
    next_flow_id: AtomicU64,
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

        if let Ok(Some(snap)) = container.load_last_known_snapshot() {
            flow_gate.set_snapshot(snap);
        }

        let resolver = Arc::new(DnsResolver::with_default_upstream(
            Arc::new(FilterEngine::empty()),
            ResolverConfig {
                protection_enabled: initial_cfg.protection_enabled,
                cname_uncloaking: initial_cfg.dns.cname_uncloaking,
                cache_enabled: initial_cfg.dns.cache_enabled,
                optimistic_cache: initial_cfg.dns.optimistic_cache,
                strip_ech_param: initial_cfg.dns.strip_ech_param,
                strip_h3_alpn: initial_cfg.dns.strip_h3_alpn,
                block_ipv6: initial_cfg.dns.block_ipv6,
                enable_dnssec_ok: initial_cfg.dns.enable_dnssec_ok,
                sequoia_private_relay_workaround: initial_cfg.dns.sequoia_private_relay_workaround,
                fallback_domains: initial_cfg.dns.fallback_domains.clone(),
                query_logging_enabled: initial_cfg.diagnostics.query_logging_enabled,
                ..ResolverConfig::default()
            },
        ));
        let tls = Arc::new(TlsMitmEngine::new());
        let filters = Arc::new(FilterPipeline::new(
            initial_cfg,
            Arc::new(HttpRuleIndex::empty()),
        ));
        let pipeline_ctx = Arc::new(PipelineContext::new(resolver, tls, filters));

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("adshield-netext")
            .build()
            .map_err(|e| e.to_string())?;

        reconfig.mark_ready();

        Ok(Self {
            runtime,
            container,
            flow_gate,
            reconfig,
            pipeline_ctx,
            tcp_flows: Mutex::new(HashMap::new()),
            next_flow_id: AtomicU64::new(1),
        })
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

    /// Persists and applies a full [`ServiceConfig`] reconfiguration, returning the computed
    /// [`ReconfigPlan`] (with A/B/C NE rules + UDP epoch bump).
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
        self.pipeline_ctx.resolver.update_config(|rc| {
            rc.protection_enabled = cfg.protection_enabled;
            rc.cname_uncloaking = cfg.dns.cname_uncloaking;
            rc.cache_enabled = cfg.dns.cache_enabled;
            rc.optimistic_cache = cfg.dns.optimistic_cache;
            rc.strip_ech_param = cfg.dns.strip_ech_param;
            rc.strip_h3_alpn = cfg.dns.strip_h3_alpn;
            rc.block_ipv6 = cfg.dns.block_ipv6;
            rc.enable_dnssec_ok = cfg.dns.enable_dnssec_ok;
            rc.sequoia_private_relay_workaround = cfg.dns.sequoia_private_relay_workaround;
            rc.fallback_domains = cfg.dns.fallback_domains.clone();
            rc.query_logging_enabled = cfg.diagnostics.query_logging_enabled;
        });
        let plan = self.reconfig.apply_network_reconfig(&cfg, host_ctx);
        if plan.close_active_udp_flows {
            self.flow_gate.prune_quic_buffers();
        }
        Ok(plan)
    }

    /// Stages and verifies an immutable `ADSHSNAP` file inside the SysExt container and swaps
    /// it atomically via `RuleHotSwap` (zero connection interruption!).
    ///
    /// # Errors
    ///
    /// Returns an error string if BLAKE3 validation or `mmap` staging fails.
    pub fn reload_staged_snapshot(&self, staged_path: &std::path::Path) -> Result<u64, String> {
        self.reconfig.run_rule_hot_swap(|| {
            let (mapped, desc) = self
                .container
                .ingest_staged_snapshot_file(staged_path)
                .map_err(|e| e.to_string())?;
            self.flow_gate.set_snapshot(mapped);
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
        let resolver = Arc::clone(&self.pipeline_ctx.resolver);
        let q = query_wire.to_vec();
        self.runtime
            .block_on(async move { resolver.resolve_wire(&q).await })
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
        let flow_id = self.next_flow_id.fetch_add(1, Ordering::Relaxed);
        let (swift_side, proxy_side) = tokio::io::duplex(TCP_FLOW_BRIDGE_WINDOW_BYTES);
        let handle = Arc::new(ActiveTcpFlow {
            swift_side: tokio::sync::Mutex::new(swift_side),
        });
        self.tcp_flows.lock().insert(flow_id, handle);

        let ctx = Arc::clone(&self.pipeline_ctx);
        let cfg = ctx.filters.config();
        let dialer = OutboundDialer::new(OutboundDialPolicy {
            outbound_proxy: cfg.network.outbound_proxy.clone().filter(|p| p.enabled),
            keepalive: cfg.network.tcp_keepalive,
            allow_private_targets: cfg.network.filter_local_networks,
            allow_loopback_targets: cfg.network.filter_loopback_connections,
            self_listen_port: None,
        });

        self.runtime.spawn(async move {
            serve_client_stream(
                proxy_side,
                ctx,
                dialer,
                Some((dst_host, dst_port)),
                app_name,
            )
            .await;
        });

        flow_id
    }

    /// Pushes client bytes read from `NEAppProxyTCPFlow.readData` into the bounded 256 KiB bridge.
    ///
    /// # Errors
    ///
    /// Returns an error string if the flow ID is unknown or the pipe is closed.
    pub fn push_tcp_client_bytes(&self, flow_id: u64, data: &[u8]) -> Result<(), String> {
        let flow = self
            .tcp_flows
            .lock()
            .get(&flow_id)
            .cloned()
            .ok_or_else(|| "unknown flow_id".to_owned())?;
        let owned = data.to_vec();
        self.runtime.block_on(async move {
            let mut stream = flow.swift_side.lock().await;
            stream.write_all(&owned).await.map_err(|e| e.to_string())
        })
    }

    /// Reads processed upstream/synthetic bytes destined for `NEAppProxyTCPFlow.write`.
    ///
    /// # Errors
    ///
    /// Returns an error string if the flow ID is unknown or read fails.
    pub fn read_tcp_server_bytes(&self, flow_id: u64, max_len: usize) -> Result<Vec<u8>, String> {
        let flow = self
            .tcp_flows
            .lock()
            .get(&flow_id)
            .cloned()
            .ok_or_else(|| "unknown flow_id".to_owned())?;
        self.runtime.block_on(async move {
            let mut stream = flow.swift_side.lock().await;
            let mut buf = vec![0u8; max_len.clamp(1, 64 * 1024)];
            let n = stream.read(&mut buf).await.map_err(|e| e.to_string())?;
            buf.truncate(n);
            Ok(buf)
        })
    }

    /// Closes and releases a bridged `NEAppProxyTCPFlow`.
    pub fn close_tcp_flow(&self, flow_id: u64) {
        let _ = self.tcp_flows.lock().remove(&flow_id);
    }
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
                .filter_map(|s| s.parse().ok())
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

/// Synchronous Three-Gate evaluation called from Swift `NETransparentProxyProvider.handleNewFlow`.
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
        let Some(ip_str) = (unsafe { cstr_to_opt_str(dst_ip_utf8) }) else {
            return FlowGateDecision::BypassNative as c_int;
        };
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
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
        engine.flow_gate.evaluate_tcp_flow(ip, dst_port, &app) as c_int
    }))
    .unwrap_or(FlowGateDecision::BypassNative as c_int)
}

/// Synchronous per-datagram UDP routing classification called from Swift `handleNewUDPFlow`.
///
/// Return codes:
/// - `0`: PassThroughRaw
/// - `1`: DispatchDnsInProcess
/// - `2`: Drop (NullIp / Blocked / gQUIC)
/// - `3`: BufferQuicInitialMore
/// - `4`: MitmHttp3Ready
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
            return 0;
        }
        // SAFETY: Validated non-null handle.
        let engine = unsafe { &*handle };
        // SAFETY: Null-checked helper.
        let Some(ip_str) = (unsafe { cstr_to_opt_str(dst_ip_utf8) }) else {
            return 0;
        };
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            return 0;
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
        match engine.flow_gate.route_udp_datagram(ip, dst_port, payload, &app) {
            UdpDatagramAction::PassThroughRaw | UdpDatagramAction::PassThroughReplay { .. } => 0,
            UdpDatagramAction::DispatchDnsInProcess => 1,
            UdpDatagramAction::DropNullIp
            | UdpDatagramAction::DropBlocked
            | UdpDatagramAction::DropGquic => 2,
            UdpDatagramAction::BufferQuicInitialMore => 3,
            UdpDatagramAction::MitmHttp3 { .. } => 4,
        }
    }))
    .unwrap_or(0)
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
