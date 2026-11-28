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
    BlockMode, DnsResolver, NetworkUpstream, ResolverConfig, UPSTREAM_PRESETS,
    upstream_preset_by_id,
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
        if let Some(upstream_id) = cfg_update.upstream_id.as_deref()
            && let Some(preset) = upstream_preset_by_id(upstream_id)
        {
            self.resolver.replace_upstream(
                preset.name.to_owned(),
                Arc::new(NetworkUpstream::new(preset.to_protocol())),
            );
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

        let preset = init
            .upstream_id
            .as_deref()
            .and_then(upstream_preset_by_id)
            .unwrap_or(&UPSTREAM_PRESETS[0]);

        let cfg = ResolverConfig {
            protection_enabled: init.protection_enabled.unwrap_or(true),
            block_mode: init.block_mode.unwrap_or(BlockMode::NullIp),
            cname_uncloaking: init.cname_uncloaking.unwrap_or(true),
            cache_enabled: init.cache_enabled.unwrap_or(true),
            query_logging_enabled,
            upstream_label: preset.name.to_owned(),
            ..ResolverConfig::default()
        };

        let upstream = Arc::new(NetworkUpstream::new(preset.to_protocol()));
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
mod jni_bridge {
    use jni::{
        Env, EnvUnowned,
        errors::{ErrorPolicy, LogErrorAndDefault},
        objects::{JByteArray, JClass, JString},
        sys::{jboolean, jint, jlong},
    };

    use super::*;

    /// Maximum single IP/UDP TUN reply packet size accepted for dynamic retry.
    const MAX_TUN_REPLY_BYTES: usize = 65_535;

    /// Error policy for `jint`-returning JNI status methods so JNI exceptions or panics
    /// return a negative AdShield error code rather than `0` (`ADSHIELD_OK`).
    struct JniStatusErrorPolicy;

    impl<E: std::error::Error> ErrorPolicy<jint, E> for JniStatusErrorPolicy {
        type Captures<'unowned_env_local: 'native_method, 'native_method> = ();

        fn on_error<'unowned_env_local: 'native_method, 'native_method>(
            _env: &mut Env<'unowned_env_local>,
            _cap: &mut Self::Captures<'unowned_env_local, 'native_method>,
            _err: E,
        ) -> jni::errors::Result<jint> {
            Ok(ADSHIELD_ERR_ENGINE)
        }

        fn on_panic<'unowned_env_local: 'native_method, 'native_method>(
            _env: &mut Env<'unowned_env_local>,
            _cap: &mut Self::Captures<'unowned_env_local, 'native_method>,
            payload: Box<dyn std::any::Any + Send + 'static>,
        ) -> jni::errors::Result<jint> {
            if let Err(drop_panic) = catch_unwind(AssertUnwindSafe(|| drop(payload))) {
                std::mem::forget(drop_panic);
            }
            Ok(ADSHIELD_ERR_PANIC)
        }
    }

    /// Converts an opaque Rust pointer into a Java `long`, preserving top-byte pointer tags
    /// (ARM64 TBI / MTE / Android Scudo allocator where bit 63 may be 1).
    pub(super) fn handle_to_jlong(ptr: *mut AdShieldEngineHandle) -> jlong {
        (ptr as usize as u64) as jlong
    }

    /// Restores an opaque Rust pointer from a Java `long` without rejecting negative `jlong`
    /// bit-patterns produced by ARM64 TBI / Scudo tagged heap pointers.
    pub(super) fn handle_from_jlong(handle: jlong) -> *mut AdShieldEngineHandle {
        if handle == 0 {
            return ptr::null_mut();
        }
        usize::try_from(handle as u64)
            .map_or(ptr::null_mut(), |addr| addr as *mut AdShieldEngineHandle)
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_adshield_app_vpn_AdShieldNative_nativeCreate<'local>(
        mut unowned_env: EnvUnowned<'local>,
        _class: JClass<'local>,
        config_json: JString<'local>,
    ) -> jlong {
        unowned_env
            .with_env(|env| -> jni::errors::Result<jlong> {
                if config_json.is_null() {
                    // SAFETY: Null config string instructs `adshield_engine_new` to use defaults.
                    let ptr = unsafe { adshield_engine_new(ptr::null()) };
                    return Ok(handle_to_jlong(ptr));
                }
                let text = config_json.try_to_string(env)?;
                let Ok(cstr) = CString::new(text) else {
                    return Ok(0);
                };
                // SAFETY: `cstr` is a valid NUL-terminated UTF-8 string alive for the call.
                let ptr = unsafe { adshield_engine_new(cstr.as_ptr()) };
                Ok(handle_to_jlong(ptr))
            })
            .resolve::<LogErrorAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_adshield_app_vpn_AdShieldNative_nativeShutdown<'local>(
        _unowned_env: EnvUnowned<'local>,
        _class: JClass<'local>,
        handle: jlong,
    ) -> jint {
        let ptr = handle_from_jlong(handle);
        // SAFETY: Null check and panic boundary enforced inside `adshield_engine_shutdown`.
        unsafe { adshield_engine_shutdown(ptr) }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_adshield_app_vpn_AdShieldNative_nativeDestroy<'local>(
        _unowned_env: EnvUnowned<'local>,
        _class: JClass<'local>,
        handle: jlong,
    ) {
        let ptr = handle_from_jlong(handle);
        // SAFETY: `ptr` came from `nativeCreate` (or is null) and is freed once after worker threads join.
        unsafe { adshield_engine_free(ptr) };
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_adshield_app_vpn_AdShieldNative_nativeReloadFromDir<'local>(
        mut unowned_env: EnvUnowned<'local>,
        _class: JClass<'local>,
        handle: jlong,
        dir_path: JString<'local>,
    ) -> jint {
        unowned_env
            .with_env(|env| -> jni::errors::Result<jint> {
                let ptr = handle_from_jlong(handle);
                if ptr.is_null() || dir_path.is_null() {
                    return Ok(ADSHIELD_ERR_NULL);
                }
                let path = dir_path.try_to_string(env)?;
                let Ok(c_path) = CString::new(path) else {
                    return Ok(ADSHIELD_ERR_UTF8);
                };
                // SAFETY: Valid handle and NUL-terminated UTF-8 C string.
                Ok(unsafe { adshield_engine_reload_from_dir(ptr, c_path.as_ptr()) })
            })
            .resolve::<JniStatusErrorPolicy>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_adshield_app_vpn_AdShieldNative_nativeSetProtectionEnabled<
        'local,
    >(
        _unowned_env: EnvUnowned<'local>,
        _class: JClass<'local>,
        handle: jlong,
        enabled: jboolean,
    ) -> jint {
        let ptr = handle_from_jlong(handle);
        // SAFETY: Null check and panic boundary enforced inside `adshield_engine_set_protection_enabled`.
        unsafe { adshield_engine_set_protection_enabled(ptr, u8::from(enabled)) }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_adshield_app_vpn_AdShieldNative_nativeUpdateConfig<'local>(
        mut unowned_env: EnvUnowned<'local>,
        _class: JClass<'local>,
        handle: jlong,
        config_json: JString<'local>,
    ) -> jint {
        unowned_env
            .with_env(|env| -> jni::errors::Result<jint> {
                let ptr = handle_from_jlong(handle);
                if ptr.is_null() || config_json.is_null() {
                    return Ok(ADSHIELD_ERR_NULL);
                }
                let text = config_json.try_to_string(env)?;
                let Ok(cstr) = CString::new(text) else {
                    return Ok(ADSHIELD_ERR_UTF8);
                };
                // SAFETY: Valid handle and NUL-terminated C string.
                Ok(unsafe { adshield_engine_update_config(ptr, cstr.as_ptr()) })
            })
            .resolve::<JniStatusErrorPolicy>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_adshield_app_vpn_AdShieldNative_nativeLoadRules<'local>(
        mut unowned_env: EnvUnowned<'local>,
        _class: JClass<'local>,
        handle: jlong,
        list_id: JString<'local>,
        rules_text: JString<'local>,
    ) -> jint {
        unowned_env
            .with_env(|env| -> jni::errors::Result<jint> {
                let ptr = handle_from_jlong(handle);
                if ptr.is_null() || list_id.is_null() || rules_text.is_null() {
                    return Ok(ADSHIELD_ERR_NULL);
                }
                let id = list_id.try_to_string(env)?;
                let rules = rules_text.try_to_string(env)?;
                let (Ok(c_id), Ok(c_rules)) = (CString::new(id), CString::new(rules)) else {
                    return Ok(ADSHIELD_ERR_UTF8);
                };
                // SAFETY: Valid handle and NUL-terminated C strings.
                Ok(unsafe { adshield_engine_load_rules(ptr, c_id.as_ptr(), c_rules.as_ptr()) })
            })
            .resolve::<JniStatusErrorPolicy>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_adshield_app_vpn_AdShieldNative_nativeRemoveRules<'local>(
        mut unowned_env: EnvUnowned<'local>,
        _class: JClass<'local>,
        handle: jlong,
        list_id: JString<'local>,
    ) -> jint {
        unowned_env
            .with_env(|env| -> jni::errors::Result<jint> {
                let ptr = handle_from_jlong(handle);
                if ptr.is_null() || list_id.is_null() {
                    return Ok(ADSHIELD_ERR_NULL);
                }
                let id = list_id.try_to_string(env)?;
                let Ok(c_id) = CString::new(id) else {
                    return Ok(ADSHIELD_ERR_UTF8);
                };
                // SAFETY: Valid handle and NUL-terminated C string.
                Ok(unsafe { adshield_engine_remove_rules(ptr, c_id.as_ptr()) })
            })
            .resolve::<JniStatusErrorPolicy>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_adshield_app_vpn_AdShieldNative_nativeSetUserRules<'local>(
        mut unowned_env: EnvUnowned<'local>,
        _class: JClass<'local>,
        handle: jlong,
        rules_text: JString<'local>,
    ) -> jint {
        unowned_env
            .with_env(|env| -> jni::errors::Result<jint> {
                let ptr = handle_from_jlong(handle);
                if ptr.is_null() || rules_text.is_null() {
                    return Ok(ADSHIELD_ERR_NULL);
                }
                let rules = rules_text.try_to_string(env)?;
                let Ok(c_rules) = CString::new(rules) else {
                    return Ok(ADSHIELD_ERR_UTF8);
                };
                // SAFETY: Valid handle and NUL-terminated C string.
                Ok(unsafe { adshield_engine_set_user_rules(ptr, c_rules.as_ptr()) })
            })
            .resolve::<JniStatusErrorPolicy>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_adshield_app_vpn_AdShieldNative_nativeProcessTunPacket<
        'local,
    >(
        mut unowned_env: EnvUnowned<'local>,
        _class: JClass<'local>,
        handle: jlong,
        packet: JByteArray<'local>,
    ) -> JByteArray<'local> {
        unowned_env
            .with_env(|env| -> jni::errors::Result<JByteArray<'local>> {
                let ptr = handle_from_jlong(handle);
                if ptr.is_null() || packet.is_null() {
                    return env.byte_array_from_slice(&[]);
                }
                let bytes = env.convert_byte_array(&packet)?;
                if bytes.is_empty() {
                    return env.byte_array_from_slice(&[]);
                }

                let mut out = vec![0u8; 4096];
                let mut written = 0usize;
                // SAFETY: Valid pointers and lengths checked inside `adshield_engine_process_tun_packet`.
                let mut status = unsafe {
                    adshield_engine_process_tun_packet(
                        ptr,
                        bytes.as_ptr(),
                        bytes.len(),
                        out.as_mut_ptr(),
                        out.len(),
                        &mut written,
                    )
                };

                if status == ADSHIELD_ERR_BUFFER_TOO_SMALL
                    && written > out.len()
                    && written <= MAX_TUN_REPLY_BYTES
                {
                    out.resize(written, 0);
                    let mut retry_written = 0usize;
                    // SAFETY: Resized output buffer has capacity >= required `written` bytes.
                    status = unsafe {
                        adshield_engine_process_tun_packet(
                            ptr,
                            bytes.as_ptr(),
                            bytes.len(),
                            out.as_mut_ptr(),
                            out.len(),
                            &mut retry_written,
                        )
                    };
                    written = retry_written;
                }

                if status != ADSHIELD_OK || written == 0 {
                    // Return a non-null empty Java `byte[0]` so Kotlin callers never suffer an NPE.
                    return env.byte_array_from_slice(&[]);
                }
                env.byte_array_from_slice(&out[..written])
            })
            .resolve::<LogErrorAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_adshield_app_vpn_AdShieldNative_nativeStatsJson<'local>(
        mut unowned_env: EnvUnowned<'local>,
        _class: JClass<'local>,
        handle: jlong,
    ) -> JString<'local> {
        unowned_env
            .with_env(|env| -> jni::errors::Result<JString<'local>> {
                let ptr = handle_from_jlong(handle);
                if ptr.is_null() {
                    return Ok(JString::null());
                }
                // SAFETY: Valid handle returns a freshly allocated NUL-terminated JSON string or null.
                let raw = unsafe { adshield_engine_stats_json(ptr) };
                if raw.is_null() {
                    return Ok(JString::null());
                }
                // SAFETY: `raw` is a valid C string returned by `adshield_engine_stats_json`.
                let json = unsafe { CStr::from_ptr(raw) }
                    .to_string_lossy()
                    .into_owned();
                // SAFETY: Free C string on the same Rust allocator side.
                unsafe { adshield_string_free(raw) };
                JString::from_str(env, json)
            })
            .resolve::<LogErrorAndDefault>()
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use adshield_dns::{DNS_PORT, build_ipv4_udp_packet, build_query_packet, parse_tun_udp_packet};

    use super::*;

    #[test]
    fn ffi_lifecycle_tun_blocking_and_exports_work_safely() {
        // Null checks never crash
        // SAFETY: Explicitly testing null-pointer rejection.
        unsafe {
            assert_eq!(
                adshield_engine_set_protection_enabled(ptr::null_mut(), 1),
                ADSHIELD_ERR_NULL
            );
            adshield_engine_free(ptr::null_mut());
            adshield_string_free(ptr::null_mut());
        }

        // SAFETY: Valid FFI creation and teardown within this test.
        unsafe {
            let handle = adshield_engine_new(ptr::null());
            assert!(!handle.is_null());

            // Fresh BYOL handle starts with 0 rules and allows all domains cleanly.
            let domain = CString::new("sub.tracker-test.example.invalid").unwrap();
            let empty_eval_ptr = adshield_engine_evaluate_domain_json(handle, domain.as_ptr(), 1);
            assert!(!empty_eval_ptr.is_null());
            let empty_eval_str = CStr::from_ptr(empty_eval_ptr).to_str().unwrap().to_owned();
            adshield_string_free(empty_eval_ptr);
            assert!(
                empty_eval_str.contains("\"Allowed\""),
                "empty BYOL engine must allow all domains, got: {empty_eval_str}"
            );

            // Load a user-supplied subscription rule list via FFI.
            let list_id = CString::new("user-privacy").unwrap();
            let list_rules =
                CString::new("||tracker-test.example.invalid^\n##.ad-banner\n").unwrap();
            assert_eq!(
                adshield_engine_load_rules(handle, list_id.as_ptr(), list_rules.as_ptr()),
                ADSHIELD_OK
            );

            // Evaluate the now-blocked test domain.
            let eval_ptr = adshield_engine_evaluate_domain_json(handle, domain.as_ptr(), 1);
            assert!(!eval_ptr.is_null());
            let eval_str = CStr::from_ptr(eval_ptr).to_str().unwrap().to_owned();
            adshield_string_free(eval_ptr);
            assert!(eval_str.contains("\"Blocked\""), "got: {eval_str}");

            // Process a raw IPv4 TUN DNS packet for a blocked domain
            let dns_q =
                build_query_packet(0xABCD, "tracker-test.example.invalid", DnsRecordType::A)
                    .unwrap();
            let tun_pkt = build_ipv4_udp_packet(
                Ipv4Addr::new(10, 111, 222, 1),
                Ipv4Addr::new(10, 111, 222, 2),
                51234,
                DNS_PORT,
                &dns_q,
            )
            .unwrap();

            // First test buffer-too-small contract
            let mut tiny = [0u8; 4];
            let mut written = 0usize;
            let rc_small = adshield_engine_process_tun_packet(
                handle,
                tun_pkt.as_ptr(),
                tun_pkt.len(),
                tiny.as_mut_ptr(),
                tiny.len(),
                &mut written,
            );
            assert_eq!(rc_small, ADSHIELD_ERR_BUFFER_TOO_SMALL);
            assert!(written > 28);

            // Now with proper buffer
            let mut reply_buf = vec![0u8; 1500];
            let rc_ok = adshield_engine_process_tun_packet(
                handle,
                tun_pkt.as_ptr(),
                tun_pkt.len(),
                reply_buf.as_mut_ptr(),
                reply_buf.len(),
                &mut written,
            );
            assert_eq!(rc_ok, ADSHIELD_OK);
            let parsed_reply = parse_tun_udp_packet(&reply_buf[..written])
                .unwrap()
                .unwrap();
            assert_eq!(parsed_reply.src_port, DNS_PORT);
            assert_eq!(parsed_reply.dst_port, 51234);
            assert_eq!(
                &parsed_reply.payload[parsed_reply.payload.len() - 4..],
                &[0, 0, 0, 0]
            );

            // Non-DNS UDP port returns ADSHIELD_IGNORED
            let non_dns = build_ipv4_udp_packet(
                Ipv4Addr::new(10, 111, 222, 1),
                Ipv4Addr::new(1, 1, 1, 1),
                51234,
                443,
                b"hello",
            )
            .unwrap();
            let rc_ignored = adshield_engine_process_tun_packet(
                handle,
                non_dns.as_ptr(),
                non_dns.len(),
                reply_buf.as_mut_ptr(),
                reply_buf.len(),
                &mut written,
            );
            assert_eq!(rc_ignored, ADSHIELD_IGNORED);
            assert_eq!(written, 0);

            // User allowlist override via FFI
            let allow_rule = CString::new("@@||sub.tracker-test.example.invalid^\n").unwrap();
            assert_eq!(
                adshield_engine_set_user_rules(handle, allow_rule.as_ptr()),
                ADSHIELD_OK
            );
            let eval2_ptr = adshield_engine_evaluate_domain_json(handle, domain.as_ptr(), 1);
            let eval2_str = CStr::from_ptr(eval2_ptr).to_str().unwrap().to_owned();
            adshield_string_free(eval2_ptr);
            assert!(eval2_str.contains("\"Allowed\""), "got: {eval2_str}");

            // Safari Content Blocker JSON export via FFI
            let safari_ptr = adshield_engine_export_safari_json(handle, 500);
            assert!(!safari_ptr.is_null());
            let safari_str = CStr::from_ptr(safari_ptr).to_str().unwrap().to_owned();
            adshield_string_free(safari_ptr);
            assert!(safari_str.contains("url-filter"));

            // Stats JSON via FFI:
            // 1) empty evaluate(sub.tracker-test.example.invalid) -> Allowed
            // 2) evaluate(sub.tracker-test.example.invalid) -> Blocked
            // 3) process_tun_packet(tracker-test.example.invalid) with tiny buffer -> Blocked
            // 4) process_tun_packet(tracker-test.example.invalid) with full buffer -> Blocked
            // 5) evaluate(sub.tracker-test.example.invalid) after user allowlist -> Allowed
            let stats_ptr = adshield_engine_stats_json(handle);
            assert!(!stats_ptr.is_null());
            let stats_str = CStr::from_ptr(stats_ptr).to_str().unwrap().to_owned();
            adshield_string_free(stats_ptr);
            assert!(
                stats_str.contains("\"blocked_queries\":3")
                    && stats_str.contains("\"allowed_queries\":2"),
                "got: {stats_str}"
            );

            adshield_engine_free(handle);
        }
    }

    #[test]
    fn ffi_transactional_rollback_live_config_update_and_concurrent_tun_processing() {
        use adshield_dns::parse_message;

        // SAFETY: Valid FFI creation, concurrent read-only calls, and teardown after thread join.
        unsafe {
            let handle = adshield_engine_new(ptr::null());
            assert!(!handle.is_null());

            // 1. Invalid user regex must return ADSHIELD_ERR_ENGINE WITHOUT poisoning `sources`!
            let bad_regex = CString::new("/([unclosed/\n").unwrap();
            assert_eq!(
                adshield_engine_set_user_rules(handle, bad_regex.as_ptr()),
                ADSHIELD_ERR_ENGINE
            );

            // Subsequent load_rules must succeed cleanly because bad user_rules was rolled back
            let list_id = CString::new("custom-extra").unwrap();
            let list_rules = CString::new("||extra-ad.example.test^\n").unwrap();
            assert_eq!(
                adshield_engine_load_rules(handle, list_id.as_ptr(), list_rules.as_ptr()),
                ADSHIELD_OK
            );

            let extra_domain = CString::new("sub.extra-ad.example.test").unwrap();
            let eval_ptr = adshield_engine_evaluate_domain_json(handle, extra_domain.as_ptr(), 1);
            let eval_str = CStr::from_ptr(eval_ptr).to_str().unwrap().to_owned();
            adshield_string_free(eval_ptr);
            assert!(eval_str.contains("\"Blocked\""), "got: {eval_str}");

            // 2. Removing the list unblocks the domain atomically
            assert_eq!(
                adshield_engine_remove_rules(handle, list_id.as_ptr()),
                ADSHIELD_OK
            );
            let eval2_ptr = adshield_engine_evaluate_domain_json(handle, extra_domain.as_ptr(), 1);
            let eval2_str = CStr::from_ptr(eval2_ptr).to_str().unwrap().to_owned();
            adshield_string_free(eval2_ptr);
            assert!(eval2_str.contains("\"Allowed\""), "got: {eval2_str}");

            // 3. Live config update switches block_mode to NxDomain without restarting engine,
            //    and a user subscription list supplies rules for concurrent TUN verification.
            let concurrent_list = CString::new("concurrent-sub").unwrap();
            let concurrent_rules = CString::new("||tracker-test.example.invalid^\n").unwrap();
            assert_eq!(
                adshield_engine_load_rules(
                    handle,
                    concurrent_list.as_ptr(),
                    concurrent_rules.as_ptr()
                ),
                ADSHIELD_OK
            );
            let cfg_update = CString::new(r#"{"block_mode":"NxDomain"}"#).unwrap();
            assert_eq!(
                adshield_engine_update_config(handle, cfg_update.as_ptr()),
                ADSHIELD_OK
            );

            // 4. Concurrent TUN packet processing across 4 OS threads
            let handle_addr = handle as usize;
            let threads: Vec<_> = (0..4u16)
                .map(|i| {
                    std::thread::spawn(move || {
                        let h = handle_addr as *mut AdShieldEngineHandle;
                        let q = build_query_packet(
                            0x2000 + i,
                            "tracker-test.example.invalid",
                            DnsRecordType::A,
                        )
                        .unwrap();
                        let pkt = build_ipv4_udp_packet(
                            Ipv4Addr::new(10, 111, 222, 1),
                            Ipv4Addr::new(10, 111, 222, 2),
                            40000 + i,
                            DNS_PORT,
                            &q,
                        )
                        .unwrap();
                        let mut out = [0u8; 1500];
                        let mut written = 0usize;
                        let rc = adshield_engine_process_tun_packet(
                            h,
                            pkt.as_ptr(),
                            pkt.len(),
                            out.as_mut_ptr(),
                            out.len(),
                            &mut written,
                        );
                        assert_eq!(rc, ADSHIELD_OK);
                        let udp = parse_tun_udp_packet(&out[..written]).unwrap().unwrap();
                        let dns = parse_message(udp.payload).unwrap();
                        assert_eq!(dns.header.id, 0x2000 + i);
                        assert_eq!(dns.header.rcode(), 3, "expected NXDOMAIN after live update");
                    })
                })
                .collect();
            for t in threads {
                t.join().expect("worker thread completed");
            }

            // 5. Malformed TUN packet returns ADSHIELD_ERR_ENGINE without panicking
            let garbage = [0xffu8; 16];
            let mut out = [0u8; 512];
            let mut written = 99usize;
            assert_eq!(
                adshield_engine_process_tun_packet(
                    handle,
                    garbage.as_ptr(),
                    garbage.len(),
                    out.as_mut_ptr(),
                    out.len(),
                    &mut written,
                ),
                ADSHIELD_ERR_ENGINE
            );
            assert_eq!(written, 0);

            adshield_engine_free(handle);
        }
    }

    #[test]
    fn ffi_reload_from_dir_handles_sanitized_ids_disabled_defaults_rollback_and_slim_memory() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "adshield_ffi_reload_{}_{}",
            std::process::id(),
            unique
        ));
        let subs_dir = dir.join("subscriptions");
        fs::create_dir_all(&subs_dir).unwrap();

        struct TempDirGuard(std::path::PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _guard = TempDirGuard(dir.clone());

        // Write user-synced state with a standard list, a tricky `list_id` containing `/` and `..`,
        // a missing/unreferenced list ID (skipped cleanly with zero built-in fallback), plus a user allow rule.
        fs::write(
            dir.join("resolver-config.json"),
            r#"{"protection_enabled":true,"block_mode":"NxDomain","cname_uncloaking":true,"cache_enabled":true,"query_logging_enabled":false}"#,
        )
        .unwrap();
        fs::write(
            dir.join("user-rules.txt"),
            "@@||allowed.tracker-test.example.invalid^\n",
        )
        .unwrap();
        fs::write(
            dir.join("active-lists.json"),
            r#"["user-privacy","vendor/custom..list","missing-list"]"#,
        )
        .unwrap();
        fs::write(
            subs_dir.join("user-privacy.txt"),
            "||tracker-test.example.invalid^\n##.ad-banner\n",
        )
        .unwrap();
        // Sanitized filename for `vendor/custom..list` is `vendor_custom__list.txt`
        assert_eq!(
            sanitize_list_id("vendor/custom..list").as_deref(),
            Some("vendor_custom__list")
        );
        fs::write(
            subs_dir.join("vendor_custom__list.txt"),
            "||sanitized-tracker.test^\n",
        )
        .unwrap();

        let dir_c = CString::new(dir.to_str().unwrap()).unwrap();
        let slim_cfg =
            CString::new(r#"{"preload_defaults":false,"retain_export_metadata":false}"#).unwrap();
        let full_cfg =
            CString::new(r#"{"preload_defaults":false,"retain_export_metadata":true}"#).unwrap();

        // SAFETY: Valid FFI handles and C strings created/freed in this test.
        unsafe {
            let slim = adshield_engine_new(slim_cfg.as_ptr());
            let full = adshield_engine_new(full_cfg.as_ptr());
            assert!(!slim.is_null() && !full.is_null());

            // Slim headless tunnel defaults `query_logging_enabled` to `false`; full defaults `true`.
            assert!(!(*slim).resolver.config().query_logging_enabled);
            assert!((*full).resolver.config().query_logging_enabled);

            assert_eq!(
                adshield_engine_reload_from_dir(slim, dir_c.as_ptr()),
                ADSHIELD_OK
            );
            assert_eq!(
                adshield_engine_reload_from_dir(full, dir_c.as_ptr()),
                ADSHIELD_OK
            );
            // Reload applied `"query_logging_enabled": false` to `full` as well.
            assert!(!(*full).resolver.config().query_logging_enabled);

            // Compare estimated RAM: `retain_export_metadata: false` must use strictly less RAM
            let stats_slim_ptr = adshield_engine_stats_json(slim);
            let stats_full_ptr = adshield_engine_stats_json(full);
            let stats_slim: serde_json::Value =
                serde_json::from_str(CStr::from_ptr(stats_slim_ptr).to_str().unwrap()).unwrap();
            let stats_full: serde_json::Value =
                serde_json::from_str(CStr::from_ptr(stats_full_ptr).to_str().unwrap()).unwrap();
            adshield_string_free(stats_slim_ptr);
            adshield_string_free(stats_full_ptr);
            assert!(
                stats_slim["estimated_memory_bytes"].as_u64().unwrap()
                    < stats_full["estimated_memory_bytes"].as_u64().unwrap()
            );

            let eval = |handle: *mut AdShieldEngineHandle, domain: &str| -> String {
                let d = CString::new(domain).unwrap();
                let ptr = adshield_engine_evaluate_domain_json(handle, d.as_ptr(), 1);
                let out = CStr::from_ptr(ptr).to_str().unwrap().to_owned();
                adshield_string_free(ptr);
                out
            };

            // User-synced lists are active; unlisted domains remain Allowed (zero built-in lists).
            assert!(eval(slim, "tracker-test.example.invalid").contains("\"Blocked\""));
            assert!(eval(slim, "sub.sanitized-tracker.test").contains("\"Blocked\""));
            assert!(eval(slim, "allowed.tracker-test.example.invalid").contains("\"Allowed\""));
            assert!(
                eval(slim, "malware-test.adshield.invalid").contains("\"Allowed\""),
                "unlisted domain must remain Allowed in pure BYOL mode"
            );
            // With `query_logging_enabled == false`, zero queried domains are buffered in RAM!
            assert!((*slim).resolver.recent_logs(10).is_empty());
            assert!((*slim).resolver.top_blocked_domains(10).is_empty());

            // Corrupt user-rules.txt with invalid regex + change config to paused -> MUST roll back BOTH!
            fs::write(dir.join("user-rules.txt"), "/([broken/\n").unwrap();
            fs::write(
                dir.join("resolver-config.json"),
                r#"{"protection_enabled":false}"#,
            )
            .unwrap();
            assert_eq!(
                adshield_engine_reload_from_dir(slim, dir_c.as_ptr()),
                ADSHIELD_ERR_ENGINE
            );
            assert!(
                eval(slim, "sub.sanitized-tracker.test").contains("\"Blocked\""),
                "failed reload must preserve previous rules and protection_enabled=true"
            );

            // Clearing active-lists.json (`[]`) and fixing user-rules removes all subscription blocks
            fs::write(dir.join("user-rules.txt"), "").unwrap();
            fs::write(dir.join("active-lists.json"), "[]").unwrap();
            fs::write(
                dir.join("resolver-config.json"),
                r#"{"protection_enabled":true}"#,
            )
            .unwrap();
            assert_eq!(
                adshield_engine_reload_from_dir(slim, dir_c.as_ptr()),
                ADSHIELD_OK
            );
            assert!(eval(slim, "tracker-test.example.invalid").contains("\"Allowed\""));
            assert!(eval(slim, "sub.sanitized-tracker.test").contains("\"Allowed\""));

            adshield_engine_free(slim);
            adshield_engine_free(full);
        }
    }

    #[test]
    fn ffi_shutdown_cancels_inflight_tun_lookup_immediately() {
        use std::time::{Duration, Instant};

        use adshield_dns::{ExchangeFuture, UpstreamTransport};

        #[derive(Debug)]
        struct HangingUpstream;
        impl UpstreamTransport for HangingUpstream {
            fn exchange<'a>(&'a self, _query_wire: &'a [u8]) -> ExchangeFuture<'a> {
                Box::pin(async {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    Err(adshield_dns::DnsError::Timeout)
                })
            }
        }

        let cfg = CString::new(r#"{"preload_defaults":false}"#).unwrap();
        // SAFETY: Valid FFI handle synchronized via thread join before `adshield_engine_free`.
        unsafe {
            let handle = adshield_engine_new(cfg.as_ptr());
            assert!(!handle.is_null());
            (*handle)
                .resolver
                .replace_upstream("Hanging".to_owned(), Arc::new(HangingUpstream));

            let handle_addr = handle as usize;
            let worker = std::thread::spawn(move || {
                let h = handle_addr as *mut AdShieldEngineHandle;
                let q = build_query_packet(0x9999, "slow.example.com", DnsRecordType::A).unwrap();
                let pkt = build_ipv4_udp_packet(
                    Ipv4Addr::new(10, 111, 222, 1),
                    Ipv4Addr::new(10, 111, 222, 2),
                    51234,
                    DNS_PORT,
                    &q,
                )
                .unwrap();
                let mut out = [0u8; 1500];
                let mut written = 42usize;
                let rc = adshield_engine_process_tun_packet(
                    h,
                    pkt.as_ptr(),
                    pkt.len(),
                    out.as_mut_ptr(),
                    out.len(),
                    &mut written,
                );
                (rc, written)
            });

            std::thread::sleep(Duration::from_millis(30));
            let t0 = Instant::now();
            assert_eq!(adshield_engine_shutdown(handle), ADSHIELD_OK);
            let (rc, written) = worker.join().expect("worker exited cleanly");
            let elapsed = t0.elapsed();

            assert_eq!(rc, ADSHIELD_ERR_SHUTDOWN);
            assert_eq!(written, 0);
            assert!(
                elapsed < Duration::from_millis(500),
                "shutdown cancellation took too long: {elapsed:?}"
            );

            // Subsequent calls after shutdown return ADSHIELD_ERR_SHUTDOWN immediately
            let q = build_query_packet(0x999a, "after-stop.example.com", DnsRecordType::A).unwrap();
            let pkt = build_ipv4_udp_packet(
                Ipv4Addr::new(10, 111, 222, 1),
                Ipv4Addr::new(10, 111, 222, 2),
                51235,
                DNS_PORT,
                &q,
            )
            .unwrap();
            let mut out = [0u8; 1500];
            let mut written = 1usize;
            assert_eq!(
                adshield_engine_process_tun_packet(
                    handle,
                    pkt.as_ptr(),
                    pkt.len(),
                    out.as_mut_ptr(),
                    out.len(),
                    &mut written,
                ),
                ADSHIELD_ERR_SHUTDOWN
            );
            assert_eq!(written, 0);

            // Reload after shutdown returns ADSHIELD_ERR_SHUTDOWN immediately without reading disk
            let tmp_dir = CString::new(std::env::temp_dir().to_str().unwrap()).unwrap();
            assert_eq!(
                adshield_engine_reload_from_dir(handle, tmp_dir.as_ptr()),
                ADSHIELD_ERR_SHUTDOWN
            );

            adshield_engine_free(handle);
        }
    }

    #[test]
    fn compact_tunnel_reload_keeps_query_logging_disabled() {
        let dir =
            std::env::temp_dir().join(format!("adshield-ffi-compact-nolog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("resolver-config.json"),
            r#"{"protection_enabled":true,"query_logging_enabled":true}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("user-rules.txt"),
            "||tracker-test.example.invalid^\n",
        )
        .unwrap();

        // Even if init config requests `query_logging_enabled: true`, compact headless tunnels
        // (`retain_export_metadata: false`) clamp query logging off at init AND on reload.
        let init_json = CString::new(
            r#"{"preload_defaults":false,"retain_export_metadata":false,"query_logging_enabled":true}"#,
        )
        .unwrap();
        let dir_c = CString::new(dir.to_str().unwrap()).unwrap();

        // SAFETY: Valid C strings and handle lifecycle managed within this test.
        unsafe {
            let handle = adshield_engine_new(init_json.as_ptr());
            assert!(!handle.is_null());

            assert_eq!(
                adshield_engine_reload_from_dir(handle, dir_c.as_ptr()),
                ADSHIELD_OK
            );

            let q = build_query_packet(0x4242, "tracker-test.example.invalid", DnsRecordType::A)
                .unwrap();
            let pkt = build_ipv4_udp_packet(
                Ipv4Addr::new(10, 0, 0, 2),
                Ipv4Addr::new(10, 0, 0, 1),
                53000,
                DNS_PORT,
                &q,
            )
            .unwrap();
            let mut out = [0u8; 1500];
            let mut written = 0usize;
            assert_eq!(
                adshield_engine_process_tun_packet(
                    handle,
                    pkt.as_ptr(),
                    pkt.len(),
                    out.as_mut_ptr(),
                    out.len(),
                    &mut written,
                ),
                ADSHIELD_OK
            );
            assert!(written > 0);

            let engine = &*handle;
            assert!(
                engine.resolver.recent_logs(16).is_empty(),
                "compact headless tunnel must never retain queried domains even after reload_from_dir"
            );
            assert!(engine.resolver.traffic_stats().blocked_queries >= 1);

            adshield_engine_free(handle);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(any(target_os = "android", feature = "jni"))]
    #[test]
    fn jni_handle_roundtrip_preserves_arm64_tagged_pointers() {
        assert!(jni_bridge::handle_from_jlong(0).is_null());

        #[cfg(target_pointer_width = "64")]
        {
            // Simulated Android 11+ ARM64 TBI / MTE / Scudo tagged heap address (bit 63 set).
            let tagged_addr: usize = 0xb400_007a_1234_5678;
            let raw_ptr = tagged_addr as *mut AdShieldEngineHandle;
            let jhandle = jni_bridge::handle_to_jlong(raw_ptr);
            assert!(
                jhandle < 0,
                "bit-63 tagged pointer must map to a negative jlong: {jhandle}"
            );
            assert_eq!(jni_bridge::handle_from_jlong(jhandle) as usize, tagged_addr);
        }

        let normal_addr: usize = 0x0000_0000_1234_5678;
        let jnormal = jni_bridge::handle_to_jlong(normal_addr as *mut AdShieldEngineHandle);
        assert_eq!(jni_bridge::handle_from_jlong(jnormal) as usize, normal_addr);
    }
}
