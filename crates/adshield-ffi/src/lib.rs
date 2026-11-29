//! C-ABI and Android JNI FFI bridge for embedding the AdShield Rust engine inside
//! iOS `NEPacketTunnelProvider` / `SFContentBlockerManager` and Android `VpnService`.

use std::{
    collections::BTreeMap,
    ffi::{CStr, CString, c_char},
    fs,
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    ptr, slice,
    sync::Arc,
};

use adshield_dns::{
    BlockMode, DnsResolver, DnsStamp, NetworkUpstream, ResolverConfig, UPSTREAM_PRESETS,
    UpstreamProtocol, upstream_preset_by_id,
};
use adshield_filter::{
    DnsRecordType, FilterEngine, FilterEngineBuilder, export_safari_content_blocker_json,
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::{
    runtime::{Builder as RuntimeBuilder, Runtime},
    sync::watch,
};

/// Operation succeeded and produced output.
pub const ADSHIELD_OK: i32 = 0;
/// Packet was valid non-DNS traffic and intentionally ignored by the tunnel.
pub const ADSHIELD_IGNORED: i32 = 1;
/// A required pointer argument was NULL.
pub const ADSHIELD_ERR_NULL: i32 = -1;
/// A string argument was not valid UTF-8.
pub const ADSHIELD_ERR_UTF8: i32 = -2;
/// Engine configuration, rule compilation, or resolution failed.
pub const ADSHIELD_ERR_ENGINE: i32 = -3;
/// Output buffer was too small; `*out_written` holds the required byte length.
pub const ADSHIELD_ERR_BUFFER_TOO_SMALL: i32 = -4;
/// Engine shutdown was requested and the in-flight operation was cancelled immediately.
pub const ADSHIELD_ERR_SHUTDOWN: i32 = -5;
/// An unexpected panic was caught at the FFI boundary.
pub const ADSHIELD_ERR_PANIC: i32 = -99;

/// Optional JSON configuration passed to [`adshield_engine_new`] or [`adshield_engine_update_config`].
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct FfiInitConfig {
    /// Master switch enabling or pausing filtering.
    pub protection_enabled: Option<bool>,
    /// Wire-format synthesis policy for blocked domains.
    pub block_mode: Option<BlockMode>,
    /// Inspect DNS answer CNAME chains for disguised trackers.
    pub cname_uncloaking: Option<bool>,
    /// Cache upstream DNS answers respecting TTL bounds.
    pub cache_enabled: Option<bool>,
    /// Retain queried domains in RAM (`QueryLogStore`). Defaults to `false` when
    /// `retain_export_metadata == Some(false)` so headless mobile tunnels do not buffer
    /// queried domains in memory.
    pub query_logging_enabled: Option<bool>,
    /// Built-in encrypted upstream preset identifier (e.g. `"cloudflare-doh"`).
    pub upstream_id: Option<String>,
    /// Optional `sdns://` DNS Stamp overriding `upstream_id` when non-empty, valid, and supported
    /// by this build (falling back cleanly to `upstream_id` otherwise).
    pub custom_sdns_stamp: Option<String>,
    /// Legacy JSON option kept for ABI compatibility (no-op in pure BYOL mode where zero
    /// built-in blocklist rules are bundled; rules are loaded via `reload_from_dir` / `load_rules`).
    pub preload_defaults: Option<bool>,
    /// Retain export-only metadata for Safari Content Blocker JSON generation.
    pub retain_export_metadata: Option<bool>,
}

/// Snapshot serialized by [`adshield_engine_stats_json`].
#[derive(Debug, Serialize)]
struct FfiStatsSnapshot {
    total_queries: u64,
    blocked_queries: u64,
    allowed_queries: u64,
    cname_blocked: u64,
    cache_hits: u64,
    estimated_bytes_saved: u64,
    active_block_rules: usize,
    active_allow_rules: usize,
    estimated_memory_bytes: usize,
}

/// Maximum size of any single rule/config file read by [`adshield_engine_reload_from_dir`] (16 MiB)
/// to protect mobile tunnel extensions against OOM on corrupted state files.
const MAX_RELOAD_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReloadError {
    Shutdown,
    Failed,
}

fn read_bounded_utf8(path: &Path) -> Result<String, ReloadError> {
    let meta = fs::metadata(path).map_err(|_| ReloadError::Failed)?;
    if meta.len() > MAX_RELOAD_FILE_BYTES {
        return Err(ReloadError::Failed);
    }
    fs::read_to_string(path).map_err(|_| ReloadError::Failed)
}

#[derive(Debug, Default)]
struct RuleSources {
    subscriptions: BTreeMap<String, String>,
    user_rules: String,
}

/// Sanitizes a subscription `list_id` into a safe filename stem (`[A-Za-z0-9_-]`),
/// matching the Swift (`AdShieldHostBridge.swift`) and Kotlin (`AdShieldHostBridge.kt`) bridges.
fn sanitize_list_id(list_id: &str) -> Option<String> {
    if list_id.is_empty() {
        return None;
    }
    let sanitized: String = list_id
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    Some(sanitized)
}

fn format_sdns_label(stamp: &DnsStamp) -> String {
    match stamp {
        DnsStamp::Doh { hostname, path, .. } => {
            if path.is_empty() || path == "/dns-query" {
                format!("DoH · {hostname}")
            } else {
                format!("DoH · {hostname}{path}")
            }
        }
        DnsStamp::Dot { hostname, .. } => format!("DoT · {hostname}"),
        DnsStamp::Doq { hostname, .. } => format!("DoQ · {hostname}"),
        DnsStamp::Dnscrypt {
            provider_name,
            addr,
            ..
        } => format!("DNSCrypt · {provider_name} ({addr})"),
        DnsStamp::Plain { addr, .. } => format!("Plain DNS · {addr}"),
        DnsStamp::OdohTarget { hostname, .. } => format!("ODoH · {hostname}"),
        DnsStamp::DnscryptRelay { addr } => format!("DNSCrypt Relay · {addr}"),
        DnsStamp::OdohRelay { hostname, .. } => format!("ODoH Relay · {hostname}"),
    }
}

/// Resolves an optional `custom_sdns_stamp` (when non-empty, valid, and compiled into this build)
/// or falls back cleanly to `upstream_id`.
fn resolve_ffi_upstream(
    custom_sdns_stamp: Option<&str>,
    upstream_id: Option<&str>,
) -> Option<(String, UpstreamProtocol)> {
    if let Some(raw_stamp) = custom_sdns_stamp.map(str::trim).filter(|s| !s.is_empty())
        && let Ok(parsed) = DnsStamp::parse(raw_stamp)
        && let Ok(proto) = parsed.to_upstream_protocol(&[])
        && proto.is_supported_in_this_build()
    {
        return Some((format_sdns_label(&parsed), proto));
    }
    if let Some(id) = upstream_id.map(str::trim).filter(|s| !s.is_empty())
        && let Some(preset) = upstream_preset_by_id(id)
    {
        return Some((preset.name.to_owned(), preset.to_protocol()));
    }
    None
}

/// Opaque engine handle owned by Swift/Obj-C or Android JNI callers.
pub struct AdShieldEngineHandle {
    resolver: Arc<DnsResolver>,
    runtime: Runtime,
    sources: Mutex<RuleSources>,
    retain_export_metadata: bool,
    shutdown_tx: watch::Sender<bool>,
}

impl AdShieldEngineHandle {
    fn build_engine_from_sources(&self, sources: &RuleSources) -> Result<FilterEngine, String> {
        if sources.subscriptions.is_empty() && sources.user_rules.is_empty() {
            return Ok(FilterEngine::empty());
        }
        let mut builder = FilterEngineBuilder::new();
        if !self.retain_export_metadata {
            builder.disable_export_metadata();
        }
        for (id, text) in &sources.subscriptions {
            if !text.is_empty() {
                builder.add_subscription_list(id, text);
            }
        }
        if !sources.user_rules.is_empty() {
            builder.add_user_rules(&sources.user_rules);
        }
        builder.build().map_err(|err| err.to_string())
    }

    fn apply_sources_update(&self, mutate: impl FnOnce(&mut RuleSources)) -> Result<(), String> {
        let mut guard = self.sources.lock();
        let mut candidate = RuleSources {
            subscriptions: guard.subscriptions.clone(),
            user_rules: guard.user_rules.clone(),
        };
        mutate(&mut candidate);
        let engine = self.build_engine_from_sources(&candidate)?;
        *guard = candidate;
        self.resolver.replace_engine(Arc::new(engine));
        Ok(())
    }

    fn reload_from_dir(&self, dir: &Path) -> Result<(), ReloadError> {
        if *self.shutdown_tx.borrow() {
            return Err(ReloadError::Shutdown);
        }
        if !dir.is_dir() {
            return Err(ReloadError::Failed);
        }

        // 1. Parse optional resolver-config.json before mutating anything.
        let config_path = dir.join("resolver-config.json");
        let parsed_config = if config_path.is_file() {
            let text = read_bounded_utf8(&config_path)?;
            let cfg =
                serde_json::from_str::<FfiInitConfig>(&text).map_err(|_| ReloadError::Failed)?;
            Some(cfg)
        } else {
            None
        };

        // 2. Read optional user-rules.txt.
        let user_rules_path = dir.join("user-rules.txt");
        let next_user_rules = if user_rules_path.is_file() {
            Some(read_bounded_utf8(&user_rules_path)?)
        } else {
            None
        };

        // 3. Parse optional active-lists.json and load every referenced subscription file.
        let active_lists_path = dir.join("active-lists.json");
        let next_subscriptions = if active_lists_path.is_file() {
            let manifest_text = read_bounded_utf8(&active_lists_path)?;
            let active_ids = serde_json::from_str::<Vec<String>>(&manifest_text)
                .map_err(|_| ReloadError::Failed)?;
            let subs_dir = dir.join("subscriptions");
            let mut loaded = BTreeMap::new();
            for list_id in active_ids {
                if *self.shutdown_tx.borrow() {
                    return Err(ReloadError::Shutdown);
                }
                let Some(safe_id) = sanitize_list_id(&list_id) else {
                    continue;
                };
                let sub_path = subs_dir.join(format!("{safe_id}.txt"));
                if sub_path.is_file() {
                    let body = read_bounded_utf8(&sub_path)?;
                    loaded.insert(list_id, body);
                }
            }
            Some(loaded)
        } else {
            None
        };

        if *self.shutdown_tx.borrow() {
            return Err(ReloadError::Shutdown);
        }

        // 4. Serialize reload commit under `self.sources` lock and compile in a single pass.
        //    If compilation fails (e.g. invalid user regex), active engine and config remain untouched.
        let mut guard = self.sources.lock();
        if *self.shutdown_tx.borrow() {
            return Err(ReloadError::Shutdown);
        }
        let candidate = RuleSources {
            subscriptions: next_subscriptions.unwrap_or_else(|| guard.subscriptions.clone()),
            user_rules: next_user_rules.unwrap_or_else(|| guard.user_rules.clone()),
        };
        let engine = self
            .build_engine_from_sources(&candidate)
            .map_err(|_| ReloadError::Failed)?;

        *guard = candidate;
        self.resolver.replace_engine(Arc::new(engine));
        if let Some(cfg_update) = parsed_config {
            self.apply_config_update(cfg_update);
        }
        Ok(())
    }

    fn apply_config_update(&self, cfg_update: FfiInitConfig) {
        if let Some((label, proto)) = resolve_ffi_upstream(
            cfg_update.custom_sdns_stamp.as_deref(),
            cfg_update.upstream_id.as_deref(),
        ) {
            self.resolver
                .replace_upstream(label, Arc::new(NetworkUpstream::new(proto)));
        }
        self.resolver.update_config(|cfg| {
            if let Some(enabled) = cfg_update.protection_enabled {
                cfg.protection_enabled = enabled;
            }
            if let Some(mode) = cfg_update.block_mode {
                cfg.block_mode = mode;
            }
            if let Some(cname) = cfg_update.cname_uncloaking {
                cfg.cname_uncloaking = cname;
            }
            if let Some(cache) = cfg_update.cache_enabled {
                cfg.cache_enabled = cache;
            }
            if let Some(logging) = cfg_update.query_logging_enabled {
                cfg.query_logging_enabled = self.retain_export_metadata && logging;
            }
        });
    }
}

/// Creates a new opaque [`AdShieldEngineHandle`].
///
/// # Safety
///
/// `config_json` must either be null or point to a valid NUL-terminated UTF-8 C string.
/// The returned pointer must be freed exactly once via [`adshield_engine_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_engine_new(
    config_json: *const c_char,
) -> *mut AdShieldEngineHandle {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let init: FfiInitConfig = if config_json.is_null() {
            FfiInitConfig::default()
        } else {
            // SAFETY: Caller guarantees `config_json` is a valid NUL-terminated C string when non-null.
            let cstr = unsafe { CStr::from_ptr(config_json) };
            let Ok(text) = cstr.to_str() else {
                return ptr::null_mut();
            };
            match serde_json::from_str(text) {
                Ok(parsed) => parsed,
                Err(_) => return ptr::null_mut(),
            }
        };

        // Compact 2-worker Tokio runtime allows concurrent TUN DNS queries without stalling
        // behind slow upstreams while staying well inside iOS's 15 MiB tunnel memory ceiling.
        let Ok(runtime) = RuntimeBuilder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        else {
            return ptr::null_mut();
        };

        let retain_export_metadata = init.retain_export_metadata.unwrap_or(true);
        let query_logging_enabled =
            retain_export_metadata && init.query_logging_enabled.unwrap_or(retain_export_metadata);
        let _ = init.preload_defaults;
        let sources = RuleSources::default();
        let engine = FilterEngine::empty();

        let (upstream_label, upstream_proto) = resolve_ffi_upstream(
            init.custom_sdns_stamp.as_deref(),
            init.upstream_id.as_deref(),
        )
        .unwrap_or_else(|| {
            let preset = &UPSTREAM_PRESETS[0];
            (preset.name.to_owned(), preset.to_protocol())
        });

        let cfg = ResolverConfig {
            protection_enabled: init.protection_enabled.unwrap_or(true),
            block_mode: init.block_mode.unwrap_or(BlockMode::NullIp),
            cname_uncloaking: init.cname_uncloaking.unwrap_or(true),
            cache_enabled: init.cache_enabled.unwrap_or(true),
            query_logging_enabled,
            upstream_label,
            ..ResolverConfig::default()
        };

        let upstream = Arc::new(NetworkUpstream::new(upstream_proto));
        let resolver = Arc::new(DnsResolver::new(Arc::new(engine), upstream, cfg));
        let (shutdown_tx, _) = watch::channel(false);

        Box::into_raw(Box::new(AdShieldEngineHandle {
            resolver,
            runtime,
            sources: Mutex::new(sources),
            retain_export_metadata,
            shutdown_tx,
        }))
    }));

    result.unwrap_or(ptr::null_mut())
}

/// Signals immediate cancellation of all in-flight DNS lookups on `handle`.
///
/// Safe to call concurrently from another thread before draining worker threads and
/// calling [`adshield_engine_free`].
///
/// # Safety
///
/// `handle` must be a valid non-null handle from [`adshield_engine_new`] that has not
/// yet been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_engine_shutdown(handle: *mut AdShieldEngineHandle) -> i32 {
    if handle.is_null() {
        return ADSHIELD_ERR_NULL;
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Null check completed above; caller guarantees handle is still alive.
        let engine = unsafe { &*handle };
        let _ = engine.shutdown_tx.send(true);
        ADSHIELD_OK
    }))
    .unwrap_or(ADSHIELD_ERR_PANIC)
}

/// Frees an [`AdShieldEngineHandle`] previously created by [`adshield_engine_new`].
///
/// # Safety
///
/// `handle` must either be null or a pointer returned by [`adshield_engine_new`] that
/// has not yet been freed and is not concurrently accessed by any other thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_engine_free(handle: *mut AdShieldEngineHandle) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Caller transfers exclusive ownership of a valid `Box::into_raw` handle.
        let boxed = unsafe { Box::from_raw(handle) };
        let _ = boxed.shutdown_tx.send(true);
        drop(boxed);
    }));
}

/// Atomically reloads resolver configuration, user rules, and user-synced subscription files
/// from `dir_path` in a single filter-engine compilation pass.
///
/// Loads only `subscriptions/<safe_id>.txt` entries referenced by `active-lists.json` plus
/// `user-rules.txt`, falling back cleanly to an empty [`FilterEngine`] when no user lists or
/// custom rules exist so encrypted DNS forwarding continues working with zero filter rules.
/// On failure, previously active rules and settings remain untouched.
///
/// # Safety
///
/// `handle` must be a valid pointer from [`adshield_engine_new`]; `dir_path` must be a
/// valid non-null NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_engine_reload_from_dir(
    handle: *mut AdShieldEngineHandle,
    dir_path: *const c_char,
) -> i32 {
    if handle.is_null() || dir_path.is_null() {
        return ADSHIELD_ERR_NULL;
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Null checks completed above; caller guarantees valid handle and C string.
        let engine = unsafe { &*handle };
        // SAFETY: Valid NUL-terminated C string guaranteed by caller contract.
        let Ok(path_str) = unsafe { CStr::from_ptr(dir_path) }.to_str() else {
            return ADSHIELD_ERR_UTF8;
        };
        match engine.reload_from_dir(Path::new(path_str)) {
            Ok(()) => ADSHIELD_OK,
            Err(ReloadError::Shutdown) => ADSHIELD_ERR_SHUTDOWN,
            Err(ReloadError::Failed) => ADSHIELD_ERR_ENGINE,
        }
    }))
    .unwrap_or(ADSHIELD_ERR_PANIC)
}

/// Loads or replaces a named user subscription rule list and recompiles the engine atomically.
///
/// # Safety
///
/// `handle` must be a valid pointer from [`adshield_engine_new`]; `list_id` and `rules_text`
/// must be valid non-null NUL-terminated UTF-8 C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_engine_load_rules(
    handle: *mut AdShieldEngineHandle,
    list_id: *const c_char,
    rules_text: *const c_char,
) -> i32 {
    if handle.is_null() || list_id.is_null() || rules_text.is_null() {
        return ADSHIELD_ERR_NULL;
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Null checks completed above; caller guarantees valid handle and C strings.
        let engine = unsafe { &*handle };
        // SAFETY: Valid NUL-terminated C string guaranteed by caller contract.
        let Ok(id) = unsafe { CStr::from_ptr(list_id) }.to_str() else {
            return ADSHIELD_ERR_UTF8;
        };
        // SAFETY: Valid NUL-terminated C string guaranteed by caller contract.
        let Ok(rules) = unsafe { CStr::from_ptr(rules_text) }.to_str() else {
            return ADSHIELD_ERR_UTF8;
        };

        match engine.apply_sources_update(|sources| {
            sources
                .subscriptions
                .insert(id.to_owned(), rules.to_owned());
        }) {
            Ok(()) => ADSHIELD_OK,
            Err(_) => ADSHIELD_ERR_ENGINE,
        }
    }))
    .unwrap_or(ADSHIELD_ERR_PANIC)
}

/// Removes a named subscription rule list and recompiles the engine atomically.
///
/// # Safety
///
/// `handle` must be a valid pointer from [`adshield_engine_new`]; `list_id` must be a valid
/// non-null NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_engine_remove_rules(
    handle: *mut AdShieldEngineHandle,
    list_id: *const c_char,
) -> i32 {
    if handle.is_null() || list_id.is_null() {
        return ADSHIELD_ERR_NULL;
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Null checks completed above; caller guarantees valid handle and C string.
        let engine = unsafe { &*handle };
        // SAFETY: Valid NUL-terminated C string guaranteed by caller contract.
        let Ok(id) = unsafe { CStr::from_ptr(list_id) }.to_str() else {
            return ADSHIELD_ERR_UTF8;
        };

        match engine.apply_sources_update(|sources| {
            sources.subscriptions.remove(id);
        }) {
            Ok(()) => ADSHIELD_OK,
            Err(_) => ADSHIELD_ERR_ENGINE,
        }
    }))
    .unwrap_or(ADSHIELD_ERR_PANIC)
}

/// Replaces user custom allow/block rules and recompiles the filter engine atomically.
///
/// If compilation fails (for example due to an invalid user regular expression), the previous
/// active rules remain intact and untouched.
///
/// # Safety
///
/// `handle` must be a valid handle pointer and `rules_text` a valid NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_engine_set_user_rules(
    handle: *mut AdShieldEngineHandle,
    rules_text: *const c_char,
) -> i32 {
    if handle.is_null() || rules_text.is_null() {
        return ADSHIELD_ERR_NULL;
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Null checks completed above; caller guarantees valid handle and C string.
        let engine = unsafe { &*handle };
        // SAFETY: Valid NUL-terminated C string guaranteed by caller contract.
        let Ok(rules) = unsafe { CStr::from_ptr(rules_text) }.to_str() else {
            return ADSHIELD_ERR_UTF8;
        };

        match engine.apply_sources_update(|sources| {
            sources.user_rules = rules.to_owned();
        }) {
            Ok(()) => ADSHIELD_OK,
            Err(_) => ADSHIELD_ERR_ENGINE,
        }
    }))
    .unwrap_or(ADSHIELD_ERR_PANIC)
}

/// Updates resolver configuration live from a UTF-8 JSON object without restarting the tunnel.
///
/// # Safety
///
/// `handle` must be a valid handle pointer and `config_json` a valid NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_engine_update_config(
    handle: *mut AdShieldEngineHandle,
    config_json: *const c_char,
) -> i32 {
    if handle.is_null() || config_json.is_null() {
        return ADSHIELD_ERR_NULL;
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Null checks completed above; caller guarantees valid handle and C string.
        let engine = unsafe { &*handle };
        // SAFETY: Valid NUL-terminated C string guaranteed by caller contract.
        let Ok(text) = unsafe { CStr::from_ptr(config_json) }.to_str() else {
            return ADSHIELD_ERR_UTF8;
        };
        let Ok(update) = serde_json::from_str::<FfiInitConfig>(text) else {
            return ADSHIELD_ERR_ENGINE;
        };
        engine.apply_config_update(update);
        ADSHIELD_OK
    }))
    .unwrap_or(ADSHIELD_ERR_PANIC)
}

/// Enables (`enabled != 0`) or pauses (`enabled == 0`) DNS privacy-filtering protection.
///
/// # Safety
///
/// `handle` must be a valid non-null handle from [`adshield_engine_new`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_engine_set_protection_enabled(
    handle: *mut AdShieldEngineHandle,
    enabled: u8,
) -> i32 {
    if handle.is_null() {
        return ADSHIELD_ERR_NULL;
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Null check completed above; handle is valid for the duration of this call.
        let engine = unsafe { &*handle };
        engine.resolver.update_config(|cfg| {
            cfg.protection_enabled = enabled != 0;
        });
        ADSHIELD_OK
    }))
    .unwrap_or(ADSHIELD_ERR_PANIC)
}

/// Processes a raw IPv4/IPv6 TUN packet and writes the DNS reply packet into `out_buf`.
///
/// # Safety
///
/// - `handle` and `out_written` must be valid non-null pointers.
/// - `packet_ptr` must be valid for reads of `packet_len` bytes.
/// - `out_buf` must be valid for writes of `out_cap` bytes (when `out_cap > 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_engine_process_tun_packet(
    handle: *mut AdShieldEngineHandle,
    packet_ptr: *const u8,
    packet_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
    out_written: *mut usize,
) -> i32 {
    if handle.is_null()
        || packet_ptr.is_null()
        || out_written.is_null()
        || (out_cap > 0 && out_buf.is_null())
    {
        return ADSHIELD_ERR_NULL;
    }

    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Null checks passed; caller guarantees pointer validity for the call duration.
        let engine = unsafe { &*handle };
        // SAFETY: Caller guarantees `packet_ptr` is readable for `packet_len` bytes.
        let packet = unsafe { slice::from_raw_parts(packet_ptr, packet_len) };

        let mut shutdown_rx = engine.shutdown_tx.subscribe();
        if *shutdown_rx.borrow() {
            // SAFETY: `out_written` was checked non-null and is writable by caller contract.
            unsafe { *out_written = 0 };
            return ADSHIELD_ERR_SHUTDOWN;
        }

        let outcome = engine.runtime.block_on(async {
            tokio::select! {
                biased;
                _ = shutdown_rx.wait_for(|&stopped| stopped) => None,
                result = engine.resolver.process_tun_packet(packet) => Some(result),
            }
        });

        let Some(result) = outcome else {
            // SAFETY: `out_written` was checked non-null and is writable by caller contract.
            unsafe { *out_written = 0 };
            return ADSHIELD_ERR_SHUTDOWN;
        };

        match result {
            Ok(None) => {
                // SAFETY: `out_written` was checked non-null and is writable by caller contract.
                unsafe { *out_written = 0 };
                ADSHIELD_IGNORED
            }
            Ok(Some(reply)) => {
                // SAFETY: `out_written` is non-null and aligned per caller contract.
                unsafe { *out_written = reply.len() };
                if reply.len() > out_cap {
                    return ADSHIELD_ERR_BUFFER_TOO_SMALL;
                }
                if !reply.is_empty() {
                    // SAFETY: `reply.len() <= out_cap` and `out_buf` is valid for `out_cap` bytes.
                    unsafe { ptr::copy_nonoverlapping(reply.as_ptr(), out_buf, reply.len()) };
                }
                ADSHIELD_OK
            }
            Err(_) => {
                // SAFETY: `out_written` is non-null and writable per caller contract.
                unsafe { *out_written = 0 };
                ADSHIELD_ERR_ENGINE
            }
        }
    }))
    .unwrap_or(ADSHIELD_ERR_PANIC)
}

/// Evaluates `domain` locally and returns a newly allocated JSON C string.
///
/// # Safety
///
/// `handle` must be valid, `domain` must be a valid NUL-terminated UTF-8 string,
/// and non-null return values must be freed with [`adshield_string_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_engine_evaluate_domain_json(
    handle: *mut AdShieldEngineHandle,
    domain: *const c_char,
    record_type: u16,
) -> *mut c_char {
    if handle.is_null() || domain.is_null() {
        return ptr::null_mut();
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Null checks completed above.
        let engine = unsafe { &*handle };
        // SAFETY: Valid NUL-terminated C string guaranteed by caller contract.
        let Ok(domain_str) = unsafe { CStr::from_ptr(domain) }.to_str() else {
            return ptr::null_mut();
        };
        let rtype = DnsRecordType::from_wire_u16(record_type);
        let Ok(inspection) = engine.resolver.inspect_domain(domain_str, rtype) else {
            return ptr::null_mut();
        };
        into_c_json(&inspection)
    }))
    .unwrap_or(ptr::null_mut())
}

/// Compiles active filter rules into Apple Safari Content Blocker JSON.
///
/// # Safety
///
/// `handle` must be valid, and non-null return values must be freed with [`adshield_string_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_engine_export_safari_json(
    handle: *mut AdShieldEngineHandle,
    max_rules: usize,
) -> *mut c_char {
    if handle.is_null() {
        return ptr::null_mut();
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Null check completed above.
        let engine = unsafe { &*handle };
        let snapshot = engine.resolver.engine();
        let Ok(json) = export_safari_content_blocker_json(&snapshot, max_rules) else {
            return ptr::null_mut();
        };
        CString::new(json).map_or(ptr::null_mut(), CString::into_raw)
    }))
    .unwrap_or(ptr::null_mut())
}

/// Returns current blocking and memory statistics as a newly allocated JSON C string.
///
/// # Safety
///
/// `handle` must be valid, and non-null return values must be freed with [`adshield_string_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_engine_stats_json(
    handle: *mut AdShieldEngineHandle,
) -> *mut c_char {
    if handle.is_null() {
        return ptr::null_mut();
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Null check completed above.
        let engine = unsafe { &*handle };
        let traffic = engine.resolver.traffic_stats();
        let filter = engine.resolver.engine().stats();
        let snapshot = FfiStatsSnapshot {
            total_queries: traffic.total_queries,
            blocked_queries: traffic.blocked_queries,
            allowed_queries: traffic.allowed_queries,
            cname_blocked: traffic.cname_blocked,
            cache_hits: traffic.cache_hits,
            estimated_bytes_saved: traffic.estimated_bytes_saved,
            active_block_rules: filter.block_rules,
            active_allow_rules: filter.allow_rules,
            estimated_memory_bytes: filter.estimated_memory_bytes,
        };
        into_c_json(&snapshot)
    }))
    .unwrap_or(ptr::null_mut())
}

/// Frees a C string previously allocated by this crate.
///
/// # Safety
///
/// `ptr` must be null or a pointer returned by one of this crate's `*_json` functions
/// that has not yet been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn adshield_string_free(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Caller transfers exclusive ownership of a pointer produced by `CString::into_raw`.
        drop(unsafe { CString::from_raw(ptr) });
    }));
}

fn into_c_json<T: Serialize>(value: &T) -> *mut c_char {
    let Ok(text) = serde_json::to_string(value) else {
        return ptr::null_mut();
    };
    CString::new(text).map_or(ptr::null_mut(), CString::into_raw)
}

/// Android JNI bindings matching `com.adshield.app.vpn.AdShieldNative` (compiled with `jni 0.22`).
#[cfg(any(target_os = "android", feature = "jni"))]
mod jni_bridge;

#[cfg(test)]
mod tests;
