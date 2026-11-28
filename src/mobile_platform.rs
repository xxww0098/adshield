//! Native mobile platform bridges for system-wide Android `VpnService` DNS filtering,
//! persistent notification-shade live status, Private DNS detection,
//! and silent background running helpers on Android & iOS.
//!
//! - **Android (`target_os = "android"`)**:
//!   - Shares [`AppController`](crate::state::AppController)'s live `Arc<DnsResolver>` directly
//!     in-process with `com.adshield.app.vpn.AdShieldVpnService` (packaged into the APK via
//!     `nsh.json` `android.libraries` + `android.application`), registering JNI methods via both
//!     `#[unsafe(no_mangle)]` exports and explicit `JNIEnv::register_native_methods` (immune to
//!     LTO/strip dead-code elimination).
//!   - Requests real Android VPN consent via `VpnService.prepare(context)` +
//!     `nsh_android::activity::start_for_result`, then launches `AdShieldVpnService` as a
//!     `FOREGROUND_SERVICE_TYPE_SPECIAL_USE` ongoing silent service.
//!   - Detects Android Private DNS (`LinkProperties.isPrivateDnsActive`), battery-optimization
//!     exemptions (`PowerManager.isIgnoringBatteryOptimizations`), and opens system notification,
//!     battery-whitelist, and network settings directly.
//! - **iOS / Desktop / Web**: clean no-op fallbacks so [`crate::state::AppController`] uses NSH's
//!   native `UserNotifications`, `open_app_settings()`, and `host_call`/`host_post("vpn.*", ...)`.

#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;

#[cfg(not(target_arch = "wasm32"))]
use adshield_dns::DnsResolver;

/// Returns `true` when running inside the real Android APK with the embedded in-process
/// `AdShieldVpnService` JNI bridge.
#[must_use]
pub const fn is_embedded_android_vpn_supported() -> bool {
    cfg!(target_os = "android")
}

/// Registers the UI controller's live [`DnsResolver`] so `AdShieldVpnService` filters real
/// system-wide Android TUN DNS packets through the exact same engine, rules, upstream DoH/DoT,
/// traffic counters, and Activity query log.
#[cfg(not(target_arch = "wasm32"))]
pub fn register_live_vpn_engine(resolver: Arc<DnsResolver>) {
    #[cfg(target_os = "android")]
    {
        android::register_live_resolver(resolver);
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = resolver;
    }
}

/// Subscribes to live Android `AdShieldVpnService` running-state transitions (e.g., started,
/// paused from the notification shade, or revoked in Android VPN settings).
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn subscribe_android_vpn_state() -> Option<tokio::sync::watch::Receiver<Option<bool>>> {
    #[cfg(target_os = "android")]
    {
        Some(android::subscribe_vpn_state())
    }
    #[cfg(not(target_os = "android"))]
    {
        None
    }
}

/// Returns `true` when `AdShieldVpnService` currently has an established TUN interface.
#[must_use]
pub fn android_is_vpn_running() -> bool {
    #[cfg(target_os = "android")]
    {
        android::is_vpn_running()
    }
    #[cfg(not(target_os = "android"))]
    {
        false
    }
}

/// Checks whether Android VPN consent is already granted (`VpnService.prepare(context) == null`).
#[must_use]
pub fn android_is_vpn_prepared() -> bool {
    #[cfg(target_os = "android")]
    {
        android::is_vpn_prepared()
    }
    #[cfg(not(target_os = "android"))]
    {
        false
    }
}

/// Requests Android VPN consent if needed (showing the OS "Connection request" dialog via
/// `nsh_android::activity::start_for_result`) and starts `AdShieldVpnService`.
///
/// Returns:
/// - `Ok(true)` when consent is granted and `AdShieldVpnService` was launched;
/// - `Ok(false)` when the user declined the OS VPN consent dialog;
/// - `Err(msg)` when starting the consent activity or service failed.
#[allow(clippy::unused_async)]
pub async fn android_prepare_and_start_vpn(
    bypass_packages: Vec<String>,
    title: String,
    body: String,
) -> Result<bool, String> {
    #[cfg(target_os = "android")]
    {
        android::prepare_and_start_vpn(bypass_packages, title, body).await
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (bypass_packages, title, body);
        Ok(false)
    }
}

/// Stops `AdShieldVpnService` and tears down the local TUN interface.
#[must_use]
pub fn android_stop_vpn() -> bool {
    #[cfg(target_os = "android")]
    {
        android::stop_vpn()
    }
    #[cfg(not(target_os = "android"))]
    {
        false
    }
}

/// Dispatches `com.adshield.app.vpn.CLEAR_DATA` to `AdShieldVpnService` so persisted Android
/// VPN preferences and local rule files are cleared cleanly on reset.
#[must_use]
pub fn android_clear_vpn_data() -> bool {
    #[cfg(target_os = "android")]
    {
        android::clear_vpn_data()
    }
    #[cfg(not(target_os = "android"))]
    {
        false
    }
}

/// Updates split-tunnel bypassed Android packages on the running `AdShieldVpnService`.
#[must_use]
pub fn android_update_vpn_bypass(bypass_packages: &[String]) -> bool {
    #[cfg(target_os = "android")]
    {
        android::update_vpn_bypass(bypass_packages)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = bypass_packages;
        false
    }
}

/// Updates the localized title/body shown on `AdShieldVpnService`'s foreground notification.
#[must_use]
pub fn android_update_vpn_status(title: &str, body: &str) -> bool {
    #[cfg(target_os = "android")]
    {
        android::update_vpn_status(title, body)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (title, body);
        false
    }
}

/// Returns the app-private Android subscription cache directory (`filesDir/adshield_vpn/subscriptions`).
#[cfg(target_os = "android")]
#[must_use]
pub fn android_vpn_subscriptions_dir() -> Option<std::path::PathBuf> {
    android::vpn_subscriptions_dir()
}

/// Persists compact Android VPN fallback config & user rules so `START_STICKY` background restarts
/// (when Android recreates `AdShieldVpnService` without launching UI) preserve user upstream DNS,
/// block mode, custom rules, and cached subscription payloads.
pub fn android_persist_vpn_fallback_state(
    upstream_id: &str,
    block_mode: adshield_dns::BlockMode,
    cname_uncloaking: bool,
    cache_enabled: bool,
    user_rules: &[String],
    active_list_ids: &[String],
) {
    #[cfg(target_os = "android")]
    android::persist_vpn_fallback_state(
        upstream_id,
        block_mode,
        cname_uncloaking,
        cache_enabled,
        user_rules,
        active_list_ids,
    );
    #[cfg(not(target_os = "android"))]
    let _ = (
        upstream_id,
        block_mode,
        cname_uncloaking,
        cache_enabled,
        user_rules,
        active_list_ids,
    );
}

/// Checks whether Android Strict Private DNS (custom DNS-over-TLS hostname) is currently active
/// on the default network, which bypasses local VPN DNS interception on Android 9+.
///
/// Returns `Some(server_name)` only when a non-empty strict Private DNS hostname is active, or
/// `None` when Private DNS is off, Automatic/Opportunistic (which falls back to VPN DNS cleanly),
/// or unavailable.
#[must_use]
pub fn android_is_private_dns_active() -> Option<String> {
    #[cfg(target_os = "android")]
    {
        android::is_private_dns_active()
    }
    #[cfg(not(target_os = "android"))]
    {
        None
    }
}

/// Posts or updates a persistent, silent status notification via Android's native
/// `NotificationManager` (`IMPORTANCE_LOW`, `setOngoing(true)`, `VISIBILITY_SECRET` so private
/// status details are hidden on lock screens), or updates `AdShieldVpnService`'s single
/// foreground notification directly when the local VPN tunnel is active.
#[must_use]
pub fn show_android_ongoing_status(
    title: &str,
    body: &str,
    channel_name: &str,
    channel_desc: &str,
) -> bool {
    #[cfg(target_os = "android")]
    {
        if android::is_vpn_running() {
            android::clear_ongoing_status();
            if android::update_vpn_status(title, body) {
                return true;
            }
        }
        android::show_ongoing_status(title, body, channel_name, channel_desc)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (title, body, channel_name, channel_desc);
        false
    }
}

/// Cancels AdShield's fallback native Android ongoing status notification (`NOTIFICATION_ID = 1002`).
pub fn clear_android_ongoing_status() {
    #[cfg(target_os = "android")]
    {
        android::clear_ongoing_status();
    }
}

/// Returns `true` when `pkg` matches an exact token in a comma-, semicolon-, or
/// whitespace-delimited package list.
#[must_use]
pub fn package_in_delimited_list(list: &str, pkg: &str) -> bool {
    let pkg = pkg.trim();
    if pkg.is_empty() {
        return false;
    }
    list.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .any(|entry| entry == pkg)
}

/// Checks whether Android has exempted AdShield from battery optimization via the standard
/// `PowerManager.isIgnoringBatteryOptimizations(packageName)` API.
#[must_use]
pub fn android_is_ignoring_battery_optimizations() -> Option<bool> {
    #[cfg(target_os = "android")]
    {
        android::is_ignoring_battery_optimizations()
    }
    #[cfg(not(target_os = "android"))]
    {
        None
    }
}

/// Checks Android's `ActivityManager.isBackgroundRestricted()` (API 28+), returning `Some(true)`
/// only when the user explicitly placed AdShield under strict background restriction.
#[must_use]
pub fn android_is_background_restricted() -> Option<bool> {
    #[cfg(target_os = "android")]
    {
        android::is_background_restricted()
    }
    #[cfg(not(target_os = "android"))]
    {
        None
    }
}

/// Opens Android's standard battery optimization settings list (falling back to the app's
/// system Application Details settings screen) without using restricted permissions.
#[allow(clippy::unused_async)]
pub async fn android_request_ignore_battery_optimizations() -> bool {
    #[cfg(target_os = "android")]
    {
        android::request_ignore_battery_optimizations().await
    }
    #[cfg(not(target_os = "android"))]
    {
        false
    }
}

/// Launches Android's dedicated App Notification Settings screen for AdShield.
#[must_use]
pub fn android_open_notification_settings() -> bool {
    #[cfg(target_os = "android")]
    {
        android::open_notification_settings()
    }
    #[cfg(not(target_os = "android"))]
    {
        false
    }
}

/// Launches Android's Network & Internet settings screen so users can disable Private DNS if needed.
#[must_use]
pub fn android_open_network_settings() -> bool {
    #[cfg(target_os = "android")]
    {
        android::open_network_settings()
    }
    #[cfg(not(target_os = "android"))]
    {
        false
    }
}

#[cfg(target_os = "android")]
mod android {
    use std::{
        ffi::c_void,
        future::Future,
        panic::{AssertUnwindSafe, catch_unwind},
        pin::Pin,
        ptr,
        sync::{
            Arc, OnceLock, RwLock,
            atomic::{AtomicBool, Ordering},
        },
    };

    use adshield_dns::{
        DnsResolver, NetworkUpstream, ResolverConfig, UPSTREAM_PRESETS, upstream_preset_by_id,
    };
    use adshield_filter::FilterEngine;
    use jni::{
        JNIEnv, JavaVM, NativeMethod,
        objects::{JByteArray, JClass, JObject, JValue},
        strings::JNIString,
        sys::{jboolean, jbyteArray, jobject, jstring},
    };
    use tokio::{
        runtime::{Builder as RuntimeBuilder, Runtime},
        sync::watch,
    };

    const VPN_SERVICE_CLASS: &str = "com.adshield.app.vpn.AdShieldVpnService";
    const ACTION_START: &str = "com.adshield.app.vpn.START";
    const ACTION_STOP: &str = "com.adshield.app.vpn.STOP";
    const ACTION_UPDATE_STATUS: &str = "com.adshield.app.vpn.UPDATE_STATUS";
    const ACTION_UPDATE_BYPASS: &str = "com.adshield.app.vpn.UPDATE_BYPASS";
    const ACTION_CLEAR_DATA: &str = "com.adshield.app.vpn.CLEAR_DATA";
    const EXTRA_BYPASS_PACKAGES: &str = "bypass_packages";
    const EXTRA_STATUS_TITLE: &str = "status_title";
    const EXTRA_STATUS_BODY: &str = "status_body";

    const STATUS_CHANNEL_ID: &str = "adshield_live_status";
    const STATUS_NOTIFICATION_ID: i32 = 1002;
    const IMPORTANCE_LOW: i32 = 2;
    const VISIBILITY_SECRET: i32 = -1;
    const PERMISSION_GRANTED: i32 = 0;
    const FLAG_ACTIVITY_NEW_TASK: i32 = 0x1000_0000;
    const FLAG_ACTIVITY_SINGLE_TOP: i32 = 0x2000_0000;
    const PENDING_INTENT_FLAGS: i32 = 0x0C00_0000; // FLAG_UPDATE_CURRENT | FLAG_IMMUTABLE
    const ANDROID_IC_DIALOG_INFO: i32 = 0x0108_009b;

    static LIVE_RESOLVER: OnceLock<RwLock<Option<Arc<DnsResolver>>>> = OnceLock::new();
    static VPN_RUNTIME: OnceLock<Runtime> = OnceLock::new();
    static VPN_STATE_TX: OnceLock<watch::Sender<Option<bool>>> = OnceLock::new();
    static VPN_ACTIVE: AtomicBool = AtomicBool::new(false);
    static NATIVES_REGISTERED: AtomicBool = AtomicBool::new(false);

    fn resolver_slot() -> &'static RwLock<Option<Arc<DnsResolver>>> {
        LIVE_RESOLVER.get_or_init(|| RwLock::new(None))
    }

    fn vpn_state_sender() -> &'static watch::Sender<Option<bool>> {
        VPN_STATE_TX.get_or_init(|| {
            let (tx, _rx) = watch::channel(None);
            tx
        })
    }

    fn vpn_runtime() -> &'static Runtime {
        VPN_RUNTIME.get_or_init(|| {
            RuntimeBuilder::new_multi_thread()
                .worker_threads(2)
                .thread_name("adshield-vpn-dns")
                .enable_all()
                .build()
                .expect("failed to build AdShield Android VPN Tokio runtime")
        })
    }

    pub(super) fn register_live_resolver(resolver: Arc<DnsResolver>) {
        if let Ok(mut guard) = resolver_slot().write() {
            *guard = Some(resolver);
        }
        // Best-effort eager JNI native registration so `AdShieldVpnService` always resolves
        // its native callbacks even under aggressive `LTO = "fat"` + `strip = "symbols"`.
        let _ = with_android_context(|env, context| {
            let _ = ensure_vpn_natives_registered(env, context);
            Ok(())
        });
    }

    pub(super) fn subscribe_vpn_state() -> watch::Receiver<Option<bool>> {
        vpn_state_sender().subscribe()
    }

    pub(super) fn is_vpn_running() -> bool {
        VPN_ACTIVE.load(Ordering::Acquire)
    }

    #[derive(serde::Serialize, serde::Deserialize)]
    struct AndroidVpnFallbackSnapshot {
        upstream_id: String,
        block_mode: adshield_dns::BlockMode,
        cname_uncloaking: bool,
        cache_enabled: bool,
        user_rules: Vec<String>,
        active_list_ids: Vec<String>,
    }

    fn vpn_data_dir() -> Option<std::path::PathBuf> {
        with_android_context(|env, context| {
            let files_dir = env
                .call_method(context, "getFilesDir", "()Ljava/io/File;", &[])?
                .l()?;
            if files_dir.is_null() {
                return Ok(None);
            }
            let path_obj = env
                .call_method(&files_dir, "getAbsolutePath", "()Ljava/lang/String;", &[])?
                .l()?;
            if path_obj.is_null() {
                return Ok(None);
            }
            let jstr = jni::objects::JString::from(path_obj);
            let s: String = env.get_string(&jstr)?.into();
            Ok((!s.is_empty()).then(|| std::path::PathBuf::from(s).join("adshield_vpn")))
        })
        .ok()
        .flatten()
    }

    pub(super) fn vpn_subscriptions_dir() -> Option<std::path::PathBuf> {
        vpn_data_dir().map(|d| d.join("subscriptions"))
    }

    pub(super) fn persist_vpn_fallback_state(
        upstream_id: &str,
        block_mode: adshield_dns::BlockMode,
        cname_uncloaking: bool,
        cache_enabled: bool,
        user_rules: &[String],
        active_list_ids: &[String],
    ) {
        let Some(dir) = vpn_data_dir() else {
            return;
        };
        if std::fs::create_dir_all(&dir).is_err() {
            return;
        }
        let snap = AndroidVpnFallbackSnapshot {
            upstream_id: upstream_id.to_owned(),
            block_mode,
            cname_uncloaking,
            cache_enabled,
            user_rules: user_rules.to_vec(),
            active_list_ids: active_list_ids.to_vec(),
        };
        if let Ok(json) = serde_json::to_vec(&snap) {
            let tmp = dir.join("vpn_fallback_state.tmp");
            let dst = dir.join("vpn_fallback_state.json");
            if std::fs::write(&tmp, &json).is_ok() {
                let _ = std::fs::rename(&tmp, &dst);
            }
        }
    }

    fn current_or_fallback_resolver() -> Arc<DnsResolver> {
        if let Ok(guard) = resolver_slot().read()
            && let Some(res) = guard.as_ref()
        {
            return Arc::clone(res);
        }

        // Sticky OS background restart recovery: restore persisted user upstream, block mode,
        // custom rules, and cached subscription payloads from app-private storage (0 built-in rules).
        let snap: Option<AndroidVpnFallbackSnapshot> = vpn_data_dir()
            .and_then(|d| std::fs::read_to_string(d.join("vpn_fallback_state.json")).ok())
            .and_then(|raw| serde_json::from_str(&raw).ok());

        let (engine, preset, cfg) = if let Some(saved) = snap {
            let mut builder = adshield_filter::FilterEngineBuilder::new();
            if let Some(subs_dir) = vpn_subscriptions_dir() {
                for id in &saved.active_list_ids {
                    let clean: String = id
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                        .take(96)
                        .collect();
                    if !clean.is_empty()
                        && let Ok(text) =
                            std::fs::read_to_string(subs_dir.join(format!("{clean}.txt")))
                    {
                        builder.add_subscription_list(id, &text);
                    }
                }
            }
            if !saved.user_rules.is_empty() {
                builder.add_user_rules(&saved.user_rules.join("\n"));
            }
            let eng = builder.build().unwrap_or_else(|_| FilterEngine::empty());
            let preset =
                upstream_preset_by_id(&saved.upstream_id).unwrap_or(&UPSTREAM_PRESETS[0]);
            let cfg = ResolverConfig {
                protection_enabled: true,
                block_mode: saved.block_mode,
                cname_uncloaking: saved.cname_uncloaking,
                cache_enabled: saved.cache_enabled,
                upstream_label: preset.name.to_owned(),
                ..ResolverConfig::default()
            };
            (eng, preset, cfg)
        } else {
            let preset =
                upstream_preset_by_id("cloudflare-doh").unwrap_or(&UPSTREAM_PRESETS[0]);
            let cfg = ResolverConfig {
                protection_enabled: true,
                upstream_label: preset.name.to_owned(),
                ..ResolverConfig::default()
            };
            (FilterEngine::empty(), preset, cfg)
        };
        let created = Arc::new(DnsResolver::new(
            Arc::new(engine),
            Arc::new(NetworkUpstream::new(preset.to_protocol())),
            cfg,
        ));

        if let Ok(mut guard) = resolver_slot().write() {
            if let Some(existing) = guard.as_ref() {
                return Arc::clone(existing);
            }
            *guard = Some(Arc::clone(&created));
        }
        created
    }

    fn format_compact_bytes(bytes: u64) -> String {
        const KIB: f64 = 1024.0;
        const MIB: f64 = 1024.0 * 1024.0;
        const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
        let b = bytes as f64;
        if b >= GIB {
            format!("{:.1} GB", b / GIB)
        } else if b >= MIB {
            format!("{:.1} MB", b / MIB)
        } else if b >= KIB {
            format!("{:.1} KB", b / KIB)
        } else {
            format!("{bytes} B")
        }
    }

    // -------------------------------------------------------------------------
    // JNI callbacks invoked by `com.adshield.app.vpn.AdShieldVpnService`
    // -------------------------------------------------------------------------

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_adshield_app_vpn_AdShieldVpnService_nativeEnsureEngineReady(
        _env: JNIEnv<'_>,
        _class: JClass<'_>,
    ) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let _ = current_or_fallback_resolver();
            let _ = vpn_runtime();
        }));
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_adshield_app_vpn_AdShieldVpnService_nativeProcessTunPacket(
        env: JNIEnv<'_>,
        _class: JClass<'_>,
        packet: JByteArray<'_>,
    ) -> jbyteArray {
        catch_unwind(AssertUnwindSafe(|| {
            if packet.is_null() {
                return ptr::null_mut();
            }
            let Ok(raw_packet) = env.convert_byte_array(&packet) else {
                return ptr::null_mut();
            };
            let resolver = current_or_fallback_resolver();
            let reply = vpn_runtime().block_on(resolver.process_tun_packet(&raw_packet));
            match reply {
                Ok(Some(reply_bytes)) if !reply_bytes.is_empty() => env
                    .byte_array_from_slice(&reply_bytes)
                    .map_or(ptr::null_mut(), JByteArray::into_raw),
                _ => ptr::null_mut(),
            }
        }))
        .unwrap_or(ptr::null_mut())
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_adshield_app_vpn_AdShieldVpnService_nativeGetStatsSummary(
        env: JNIEnv<'_>,
        _class: JClass<'_>,
    ) -> jstring {
        catch_unwind(AssertUnwindSafe(|| {
            let resolver = current_or_fallback_resolver();
            let traffic = resolver.traffic_stats();
            let rules = resolver.engine().stats().total_dns_rules();
            let saved = format_compact_bytes(traffic.estimated_bytes_saved);
            let summary = format!(
                "↑ {} · ↓ {} · {} rules",
                traffic.blocked_queries, saved, rules
            );
            env.new_string(summary)
                .map_or(ptr::null_mut(), jni::objects::JString::into_raw)
        }))
        .unwrap_or(ptr::null_mut())
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_adshield_app_vpn_AdShieldVpnService_nativeOnVpnStateChanged(
        _env: JNIEnv<'_>,
        _class: JClass<'_>,
        active: jboolean,
    ) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let is_active = active != 0;
            VPN_ACTIVE.store(is_active, Ordering::Release);
            let _ = vpn_state_sender().send(Some(is_active));
        }));
    }

    fn load_app_class<'local>(
        env: &mut JNIEnv<'local>,
        context: &JObject<'_>,
        class_name: &str,
    ) -> jni::errors::Result<JClass<'local>> {
        let loader = env
            .call_method(context, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?
            .l()?;
        let j_name = env.new_string(class_name)?;
        let cls_obj = env
            .call_method(
                &loader,
                "loadClass",
                "(Ljava/lang/String;)Ljava/lang/Class;",
                &[JValue::Object(&j_name)],
            )?
            .l()?;
        Ok(JClass::from(cls_obj))
    }

    fn ensure_vpn_natives_registered<'local>(
        env: &mut JNIEnv<'local>,
        context: &JObject<'local>,
    ) -> jni::errors::Result<()> {
        if NATIVES_REGISTERED.load(Ordering::Acquire) {
            return Ok(());
        }
        let cls = load_app_class(env, context, VPN_SERVICE_CLASS)?;
        let methods = [
            NativeMethod {
                name: JNIString::from("nativeEnsureEngineReady"),
                sig: JNIString::from("()V"),
                fn_ptr: Java_com_adshield_app_vpn_AdShieldVpnService_nativeEnsureEngineReady
                    as *const () as *mut c_void,
            },
            NativeMethod {
                name: JNIString::from("nativeProcessTunPacket"),
                sig: JNIString::from("([B)[B"),
                fn_ptr: Java_com_adshield_app_vpn_AdShieldVpnService_nativeProcessTunPacket
                    as *const () as *mut c_void,
            },
            NativeMethod {
                name: JNIString::from("nativeGetStatsSummary"),
                sig: JNIString::from("()Ljava/lang/String;"),
                fn_ptr: Java_com_adshield_app_vpn_AdShieldVpnService_nativeGetStatsSummary
                    as *const () as *mut c_void,
            },
            NativeMethod {
                name: JNIString::from("nativeOnVpnStateChanged"),
                sig: JNIString::from("(Z)V"),
                fn_ptr: Java_com_adshield_app_vpn_AdShieldVpnService_nativeOnVpnStateChanged
                    as *const () as *mut c_void,
            },
        ];
        env.register_native_methods(&cls, &methods)?;
        NATIVES_REGISTERED.store(true, Ordering::Release);
        Ok(())
    }

    fn build_string_array_list<'local>(
        env: &mut JNIEnv<'local>,
        items: &[String],
    ) -> jni::errors::Result<JObject<'local>> {
        let list = env.new_object(
            "java/util/ArrayList",
            "(I)V",
            &[JValue::Int(i32::try_from(items.len()).unwrap_or(0))],
        )?;
        for item in items {
            let j_item = env.new_string(item)?;
            let _ = env.call_method(
                &list,
                "add",
                "(Ljava/lang/Object;)Z",
                &[JValue::Object(&j_item)],
            )?;
        }
        Ok(list)
    }

    fn start_vpn_service_on_env<'local>(
        env: &mut JNIEnv<'local>,
        context: &JObject<'local>,
        bypass_packages: &[String],
        title: &str,
        body: &str,
    ) -> jni::errors::Result<bool> {
        ensure_vpn_natives_registered(env, context)?;
        let cls = load_app_class(env, context, VPN_SERVICE_CLASS)?;
        let intent = env.new_object(
            "android/content/Intent",
            "(Landroid/content/Context;Ljava/lang/Class;)V",
            &[JValue::Object(context), JValue::Object(&cls)],
        )?;
        let j_action = env.new_string(ACTION_START)?;
        let _ = env.call_method(
            &intent,
            "setAction",
            "(Ljava/lang/String;)Landroid/content/Intent;",
            &[JValue::Object(&j_action)],
        )?;

        let k_bypass = env.new_string(EXTRA_BYPASS_PACKAGES)?;
        let j_bypass = build_string_array_list(env, bypass_packages)?;
        let _ = env.call_method(
            &intent,
            "putStringArrayListExtra",
            "(Ljava/lang/String;Ljava/util/ArrayList;)Landroid/content/Intent;",
            &[JValue::Object(&k_bypass), JValue::Object(&j_bypass)],
        )?;

        let k_title = env.new_string(EXTRA_STATUS_TITLE)?;
        let v_title = env.new_string(title)?;
        let _ = env.call_method(
            &intent,
            "putExtra",
            "(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;",
            &[JValue::Object(&k_title), JValue::Object(&v_title)],
        )?;

        let k_body = env.new_string(EXTRA_STATUS_BODY)?;
        let v_body = env.new_string(body)?;
        let _ = env.call_method(
            &intent,
            "putExtra",
            "(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;",
            &[JValue::Object(&k_body), JValue::Object(&v_body)],
        )?;

        if sdk_int(env) >= 26 {
            let _ = env.call_method(
                context,
                "startForegroundService",
                "(Landroid/content/Intent;)Landroid/content/ComponentName;",
                &[JValue::Object(&intent)],
            )?;
        } else {
            let _ = env.call_method(
                context,
                "startService",
                "(Landroid/content/Intent;)Landroid/content/ComponentName;",
                &[JValue::Object(&intent)],
            )?;
        }
        Ok(true)
    }

    pub(super) fn is_vpn_prepared() -> bool {
        with_android_context(|env, context| {
            let prepare_intent = env
                .call_static_method(
                    "android/net/VpnService",
                    "prepare",
                    "(Landroid/content/Context;)Landroid/content/Intent;",
                    &[JValue::Object(context)],
                )?
                .l()?;
            Ok(prepare_intent.is_null())
        })
        .unwrap_or(false)
    }

    enum PrepareStep {
        Started(bool),
        NeedConsent(
            Pin<
                Box<
                    dyn Future<
                            Output = Result<
                                nsh_android::activity::ActivityResult,
                                nsh_android::activity::ActivityError,
                            >,
                        > + Send,
                >,
            >,
        ),
    }

    pub(super) async fn prepare_and_start_vpn(
        bypass_packages: Vec<String>,
        title: String,
        body: String,
    ) -> Result<bool, String> {
        let step = with_android_context(|env, context| {
            ensure_vpn_natives_registered(env, context)?;
            let prepare_intent = env
                .call_static_method(
                    "android/net/VpnService",
                    "prepare",
                    "(Landroid/content/Context;)Landroid/content/Intent;",
                    &[JValue::Object(context)],
                )?
                .l()?;
            if prepare_intent.is_null() {
                let started =
                    start_vpn_service_on_env(env, context, &bypass_packages, &title, &body)?;
                Ok(PrepareStep::Started(started))
            } else {
                let fut = nsh_android::activity::start_for_result(env, &prepare_intent);
                Ok(PrepareStep::NeedConsent(Box::pin(fut)))
            }
        });

        let Some(step) = step else {
            return Err("Android VPN service bridge unavailable".to_owned());
        };

        match step {
            PrepareStep::Started(ok) => Ok(ok),
            PrepareStep::NeedConsent(fut) => match fut.await {
                Ok(res) if res.code == nsh_android::activity::RESULT_OK => {
                    let started = with_android_context(|env, context| {
                        start_vpn_service_on_env(env, context, &bypass_packages, &title, &body)
                    })
                    .unwrap_or(false);
                    if started {
                        Ok(true)
                    } else {
                        Err("Failed to launch AdShieldVpnService after VPN consent".to_owned())
                    }
                }
                Ok(_) => Ok(false),
                Err(err) => Err(err.to_string()),
            },
        }
    }

    pub(super) fn stop_vpn() -> bool {
        with_android_context(|env, context| {
            let cls = load_app_class(env, context, VPN_SERVICE_CLASS)?;
            let intent = env.new_object(
                "android/content/Intent",
                "(Landroid/content/Context;Ljava/lang/Class;)V",
                &[JValue::Object(context), JValue::Object(&cls)],
            )?;
            let j_action = env.new_string(ACTION_STOP)?;
            let _ = env.call_method(
                &intent,
                "setAction",
                "(Ljava/lang/String;)Landroid/content/Intent;",
                &[JValue::Object(&j_action)],
            )?;
            let _ = env.call_method(
                context,
                "startService",
                "(Landroid/content/Intent;)Landroid/content/ComponentName;",
                &[JValue::Object(&intent)],
            )?;
            VPN_ACTIVE.store(false, Ordering::Release);
            Ok(true)
        })
        .unwrap_or(false)
    }

    pub(super) fn clear_vpn_data() -> bool {
        clear_ongoing_status();
        if let Some(dir) = vpn_data_dir() {
            let _ = std::fs::remove_dir_all(dir);
        }
        with_android_context(|env, context| {
            let cls = load_app_class(env, context, VPN_SERVICE_CLASS)?;
            let intent = env.new_object(
                "android/content/Intent",
                "(Landroid/content/Context;Ljava/lang/Class;)V",
                &[JValue::Object(context), JValue::Object(&cls)],
            )?;
            let j_action = env.new_string(ACTION_CLEAR_DATA)?;
            let _ = env.call_method(
                &intent,
                "setAction",
                "(Ljava/lang/String;)Landroid/content/Intent;",
                &[JValue::Object(&j_action)],
            )?;
            let _ = env.call_method(
                context,
                "startService",
                "(Landroid/content/Intent;)Landroid/content/ComponentName;",
                &[JValue::Object(&intent)],
            )?;
            VPN_ACTIVE.store(false, Ordering::Release);
            Ok(true)
        })
        .unwrap_or(false)
    }

    pub(super) fn update_vpn_bypass(bypass_packages: &[String]) -> bool {
        if !is_vpn_running() {
            return false;
        }
        with_android_context(|env, context| {
            let cls = load_app_class(env, context, VPN_SERVICE_CLASS)?;
            let intent = env.new_object(
                "android/content/Intent",
                "(Landroid/content/Context;Ljava/lang/Class;)V",
                &[JValue::Object(context), JValue::Object(&cls)],
            )?;
            let j_action = env.new_string(ACTION_UPDATE_BYPASS)?;
            let _ = env.call_method(
                &intent,
                "setAction",
                "(Ljava/lang/String;)Landroid/content/Intent;",
                &[JValue::Object(&j_action)],
            )?;
            let k_bypass = env.new_string(EXTRA_BYPASS_PACKAGES)?;
            let j_bypass = build_string_array_list(env, bypass_packages)?;
            let _ = env.call_method(
                &intent,
                "putStringArrayListExtra",
                "(Ljava/lang/String;Ljava/util/ArrayList;)Landroid/content/Intent;",
                &[JValue::Object(&k_bypass), JValue::Object(&j_bypass)],
            )?;
            let _ = env.call_method(
                context,
                "startService",
                "(Landroid/content/Intent;)Landroid/content/ComponentName;",
                &[JValue::Object(&intent)],
            )?;
            Ok(true)
        })
        .unwrap_or(false)
    }

    pub(super) fn update_vpn_status(title: &str, body: &str) -> bool {
        if !is_vpn_running() {
            return false;
        }
        with_android_context(|env, context| {
            let cls = load_app_class(env, context, VPN_SERVICE_CLASS)?;
            let intent = env.new_object(
                "android/content/Intent",
                "(Landroid/content/Context;Ljava/lang/Class;)V",
                &[JValue::Object(context), JValue::Object(&cls)],
            )?;
            let j_action = env.new_string(ACTION_UPDATE_STATUS)?;
            let _ = env.call_method(
                &intent,
                "setAction",
                "(Ljava/lang/String;)Landroid/content/Intent;",
                &[JValue::Object(&j_action)],
            )?;
            let k_title = env.new_string(EXTRA_STATUS_TITLE)?;
            let v_title = env.new_string(title)?;
            let _ = env.call_method(
                &intent,
                "putExtra",
                "(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;",
                &[JValue::Object(&k_title), JValue::Object(&v_title)],
            )?;
            let k_body = env.new_string(EXTRA_STATUS_BODY)?;
            let v_body = env.new_string(body)?;
            let _ = env.call_method(
                &intent,
                "putExtra",
                "(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;",
                &[JValue::Object(&k_body), JValue::Object(&v_body)],
            )?;
            let _ = env.call_method(
                context,
                "startService",
                "(Landroid/content/Intent;)Landroid/content/ComponentName;",
                &[JValue::Object(&intent)],
            )?;
            Ok(true)
        })
        .unwrap_or(false)
    }

    pub(super) fn is_private_dns_active() -> Option<String> {
        with_android_context(|env, context| {
            if sdk_int(env) < 28 {
                return Ok(None);
            }
            let service_name = env.new_string("connectivity")?;
            let cm = env
                .call_method(
                    context,
                    "getSystemService",
                    "(Ljava/lang/String;)Ljava/lang/Object;",
                    &[JValue::Object(&service_name)],
                )?
                .l()?;
            if cm.is_null() {
                return Ok(None);
            }
            let active_net = env
                .call_method(&cm, "getActiveNetwork", "()Landroid/net/Network;", &[])?
                .l()?;
            if active_net.is_null() {
                return Ok(None);
            }
            let link_props = env
                .call_method(
                    &cm,
                    "getLinkProperties",
                    "(Landroid/net/Network;)Landroid/net/LinkProperties;",
                    &[JValue::Object(&active_net)],
                )?
                .l()?;
            if link_props.is_null() {
                return Ok(None);
            }
            let active = env
                .call_method(&link_props, "isPrivateDnsActive", "()Z", &[])?
                .z()?;
            if !active {
                return Ok(None);
            }
            let host_obj = env
                .call_method(
                    &link_props,
                    "getPrivateDnsServerName",
                    "()Ljava/lang/String;",
                    &[],
                )?
                .l()?;
            if host_obj.is_null() {
                // Opportunistic/Automatic Private DNS falls back to our local VPN DNS servers cleanly;
                // only warn when Strict Private DNS has an explicit custom DoT hostname configured.
                return Ok(None);
            }
            let host_jstr: &jni::objects::JString<'_> = (&host_obj).into();
            let host = String::from(env.get_string(host_jstr)?);
            if host.trim().is_empty() {
                Ok(None)
            } else {
                Ok(Some(host))
            }
        })
        .flatten()
    }

    pub(super) fn open_network_settings() -> bool {
        with_android_context(|env, context| {
            for action_str in [
                "android.settings.WIRELESS_SETTINGS",
                "android.settings.SETTINGS",
            ] {
                let action = env.new_string(action_str)?;
                let intent = env.new_object(
                    "android/content/Intent",
                    "(Ljava/lang/String;)V",
                    &[JValue::Object(&action)],
                )?;
                let _ = env.call_method(
                    &intent,
                    "addFlags",
                    "(I)Landroid/content/Intent;",
                    &[JValue::Int(FLAG_ACTIVITY_NEW_TASK)],
                )?;
                if env
                    .call_method(
                        context,
                        "startActivity",
                        "(Landroid/content/Intent;)V",
                        &[JValue::Object(&intent)],
                    )
                    .is_ok()
                {
                    return Ok(true);
                }
                if env.exception_check().unwrap_or(false) {
                    let _ = env.exception_clear();
                }
            }
            Ok(false)
        })
        .unwrap_or(false)
    }

    fn with_android_context<T>(
        f: impl for<'local> FnOnce(&mut JNIEnv<'local>, &JObject<'local>) -> jni::errors::Result<T>,
    ) -> Option<T> {
        let android_ctx = ndk_context::android_context();
        let vm_ptr = android_ctx.vm();
        let ctx_ptr = android_ctx.context();
        if vm_ptr.is_null() || ctx_ptr.is_null() {
            return None;
        }
        // SAFETY: `ndk_context` is initialized once by `nsh-platform-android` with the
        // process-lifetime `JavaVM*` and a leaked global reference to the Application `Context`.
        let vm = unsafe { JavaVM::from_raw(vm_ptr.cast()) }.ok()?;
        let mut env = vm.attach_current_thread().ok()?;
        let res: jni::errors::Result<T> = env.with_local_frame(64, |env| {
            // SAFETY: `ctx_ptr` is a valid global reference held for the lifetime of the process;
            // `JObject` does not delete the reference on drop.
            let context = unsafe { JObject::from_raw(ctx_ptr as jobject) };
            let out = f(env, &context);
            if env.exception_check().unwrap_or(false) {
                let _ = env.exception_clear();
            }
            out
        });
        res.ok()
    }

    fn sdk_int(env: &mut JNIEnv<'_>) -> i32 {
        env.get_static_field("android/os/Build$VERSION", "SDK_INT", "I")
            .and_then(|v| v.i())
            .unwrap_or(26)
    }

    fn can_post_notifications(
        env: &mut JNIEnv<'_>,
        context: &JObject<'_>,
        nm: &JObject<'_>,
    ) -> bool {
        if sdk_int(env) >= 33 {
            let Ok(perm) = env.new_string("android.permission.POST_NOTIFICATIONS") else {
                return false;
            };
            let granted = env
                .call_method(
                    context,
                    "checkSelfPermission",
                    "(Ljava/lang/String;)I",
                    &[JValue::Object(&perm)],
                )
                .and_then(|v| v.i())
                .unwrap_or(-1);
            if granted != PERMISSION_GRANTED {
                return false;
            }
        }
        env.call_method(nm, "areNotificationsEnabled", "()Z", &[])
            .and_then(|v| v.z())
            .unwrap_or(false)
    }

    pub(super) fn show_ongoing_status(
        title: &str,
        body: &str,
        channel_name: &str,
        channel_desc: &str,
    ) -> bool {
        with_android_context(|env, context| {
            let service_name = env.new_string("notification")?;
            let nm = env
                .call_method(
                    context,
                    "getSystemService",
                    "(Ljava/lang/String;)Ljava/lang/Object;",
                    &[JValue::Object(&service_name)],
                )?
                .l()?;
            if nm.is_null() || !can_post_notifications(env, context, &nm) {
                return Ok(false);
            }

            let sdk = sdk_int(env);
            let channel_id = env.new_string(STATUS_CHANNEL_ID)?;
            if sdk >= 26 {
                let existing = env
                    .call_method(
                        &nm,
                        "getNotificationChannel",
                        "(Ljava/lang/String;)Landroid/app/NotificationChannel;",
                        &[JValue::Object(&channel_id)],
                    )?
                    .l()?;
                if existing.is_null() {
                    let j_name = env.new_string(channel_name)?;
                    let channel = env.new_object(
                        "android/app/NotificationChannel",
                        "(Ljava/lang/String;Ljava/lang/CharSequence;I)V",
                        &[
                            JValue::Object(&channel_id),
                            JValue::Object(&j_name),
                            JValue::Int(IMPORTANCE_LOW),
                        ],
                    )?;
                    let _ = env.call_method(&channel, "setShowBadge", "(Z)V", &[JValue::Bool(0)]);
                    let _ = env.call_method(
                        &channel,
                        "setLockscreenVisibility",
                        "(I)V",
                        &[JValue::Int(VISIBILITY_SECRET)],
                    );
                    if let Ok(j_desc) = env.new_string(channel_desc) {
                        let _ = env.call_method(
                            &channel,
                            "setDescription",
                            "(Ljava/lang/String;)V",
                            &[JValue::Object(&j_desc)],
                        );
                    }
                    env.call_method(
                        &nm,
                        "createNotificationChannel",
                        "(Landroid/app/NotificationChannel;)V",
                        &[JValue::Object(&channel)],
                    )?;
                }
            }

            let builder = if sdk >= 26 {
                env.new_object(
                    "android/app/Notification$Builder",
                    "(Landroid/content/Context;Ljava/lang/String;)V",
                    &[JValue::Object(context), JValue::Object(&channel_id)],
                )?
            } else {
                env.new_object(
                    "android/app/Notification$Builder",
                    "(Landroid/content/Context;)V",
                    &[JValue::Object(context)],
                )?
            };

            let app_info = env
                .call_method(
                    context,
                    "getApplicationInfo",
                    "()Landroid/content/pm/ApplicationInfo;",
                    &[],
                )?
                .l()?;
            let app_icon = if app_info.is_null() {
                0
            } else {
                env.get_field(&app_info, "icon", "I")
                    .and_then(|v| v.i())
                    .unwrap_or(0)
            };
            let small_icon = if app_icon != 0 {
                app_icon
            } else {
                ANDROID_IC_DIALOG_INFO
            };

            let j_title = env.new_string(title)?;
            let j_body = env.new_string(body)?;
            let j_category = env.new_string("service")?;

            let _ = env.call_method(
                &builder,
                "setSmallIcon",
                "(I)Landroid/app/Notification$Builder;",
                &[JValue::Int(small_icon)],
            )?;
            let _ = env.call_method(
                &builder,
                "setContentTitle",
                "(Ljava/lang/CharSequence;)Landroid/app/Notification$Builder;",
                &[JValue::Object(&j_title)],
            )?;
            let _ = env.call_method(
                &builder,
                "setContentText",
                "(Ljava/lang/CharSequence;)Landroid/app/Notification$Builder;",
                &[JValue::Object(&j_body)],
            )?;
            let _ = env.call_method(
                &builder,
                "setOngoing",
                "(Z)Landroid/app/Notification$Builder;",
                &[JValue::Bool(1)],
            )?;
            let _ = env.call_method(
                &builder,
                "setOnlyAlertOnce",
                "(Z)Landroid/app/Notification$Builder;",
                &[JValue::Bool(1)],
            )?;
            let _ = env.call_method(
                &builder,
                "setAutoCancel",
                "(Z)Landroid/app/Notification$Builder;",
                &[JValue::Bool(0)],
            )?;
            let _ = env.call_method(
                &builder,
                "setShowWhen",
                "(Z)Landroid/app/Notification$Builder;",
                &[JValue::Bool(1)],
            )?;
            let _ = env.call_method(
                &builder,
                "setVisibility",
                "(I)Landroid/app/Notification$Builder;",
                &[JValue::Int(VISIBILITY_SECRET)],
            )?;
            let _ = env.call_method(
                &builder,
                "setCategory",
                "(Ljava/lang/String;)Landroid/app/Notification$Builder;",
                &[JValue::Object(&j_category)],
            )?;

            let pkg = env
                .call_method(context, "getPackageName", "()Ljava/lang/String;", &[])?
                .l()?;
            let pm = env
                .call_method(
                    context,
                    "getPackageManager",
                    "()Landroid/content/pm/PackageManager;",
                    &[],
                )?
                .l()?;
            if !pm.is_null() && !pkg.is_null() {
                let launch = env
                    .call_method(
                        &pm,
                        "getLaunchIntentForPackage",
                        "(Ljava/lang/String;)Landroid/content/Intent;",
                        &[JValue::Object(&pkg)],
                    )?
                    .l()?;
                if !launch.is_null() {
                    let _ = env.call_method(
                        &launch,
                        "addFlags",
                        "(I)Landroid/content/Intent;",
                        &[JValue::Int(FLAG_ACTIVITY_SINGLE_TOP)],
                    );
                    let pi = env
                        .call_static_method(
                            "android/app/PendingIntent",
                            "getActivity",
                            "(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;",
                            &[
                                JValue::Object(context),
                                JValue::Int(STATUS_NOTIFICATION_ID),
                                JValue::Object(&launch),
                                JValue::Int(PENDING_INTENT_FLAGS),
                            ],
                        )?
                        .l()?;
                    if !pi.is_null() {
                        let _ = env.call_method(
                            &builder,
                            "setContentIntent",
                            "(Landroid/app/PendingIntent;)Landroid/app/Notification$Builder;",
                            &[JValue::Object(&pi)],
                        );
                    }
                }
            }

            let notification = env
                .call_method(&builder, "build", "()Landroid/app/Notification;", &[])?
                .l()?;
            if notification.is_null() {
                return Ok(false);
            }
            env.call_method(
                &nm,
                "notify",
                "(ILandroid/app/Notification;)V",
                &[
                    JValue::Int(STATUS_NOTIFICATION_ID),
                    JValue::Object(&notification),
                ],
            )?;
            Ok(true)
        })
        .unwrap_or(false)
    }

    pub(super) fn clear_ongoing_status() {
        let _ = with_android_context(|env, context| {
            let service_name = env.new_string("notification")?;
            let nm = env
                .call_method(
                    context,
                    "getSystemService",
                    "(Ljava/lang/String;)Ljava/lang/Object;",
                    &[JValue::Object(&service_name)],
                )?
                .l()?;
            if !nm.is_null() {
                env.call_method(
                    &nm,
                    "cancel",
                    "(I)V",
                    &[JValue::Int(STATUS_NOTIFICATION_ID)],
                )?;
            }
            Ok(())
        });
    }

    fn clear_jni_exception(env: &mut JNIEnv<'_>) {
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
        }
    }

    pub(super) fn is_ignoring_battery_optimizations() -> Option<bool> {
        with_android_context(|env, context| {
            let pkg_obj = env
                .call_method(context, "getPackageName", "()Ljava/lang/String;", &[])?
                .l()?;
            if pkg_obj.is_null() {
                return Ok(false);
            }

            let service_name = env.new_string("power")?;
            let pm = env
                .call_method(
                    context,
                    "getSystemService",
                    "(Ljava/lang/String;)Ljava/lang/Object;",
                    &[JValue::Object(&service_name)],
                )?
                .l()?;
            if pm.is_null() {
                return Ok(false);
            }
            let ignoring = env
                .call_method(
                    &pm,
                    "isIgnoringBatteryOptimizations",
                    "(Ljava/lang/String;)Z",
                    &[JValue::Object(&pkg_obj)],
                )?
                .z()?;
            Ok(ignoring)
        })
    }

    pub(super) fn is_background_restricted() -> Option<bool> {
        with_android_context(|env, context| {
            if sdk_int(env) < 28 {
                return Ok(false);
            }
            let service_name = env.new_string("activity")?;
            let am = env
                .call_method(
                    context,
                    "getSystemService",
                    "(Ljava/lang/String;)Ljava/lang/Object;",
                    &[JValue::Object(&service_name)],
                )?
                .l()?;
            if am.is_null() {
                return Ok(false);
            }
            let restricted = env
                .call_method(&am, "isBackgroundRestricted", "()Z", &[])?
                .z()?;
            Ok(restricted)
        })
    }

    type ActivityResultFuture = Pin<
        Box<
            dyn Future<
                    Output = Result<
                        nsh_android::activity::ActivityResult,
                        nsh_android::activity::ActivityError,
                    >,
                > + Send,
        >,
    >;

    fn build_settings_intent<'local>(
        env: &mut JNIEnv<'local>,
        action: &str,
        data_uri: Option<&str>,
        new_task: bool,
    ) -> jni::errors::Result<JObject<'local>> {
        let j_action = env.new_string(action)?;
        let intent = if let Some(uri_raw) = data_uri {
            let j_uri_str = env.new_string(uri_raw)?;
            let uri = env
                .call_static_method(
                    "android/net/Uri",
                    "parse",
                    "(Ljava/lang/String;)Landroid/net/Uri;",
                    &[JValue::Object(&j_uri_str)],
                )?
                .l()?;
            env.new_object(
                "android/content/Intent",
                "(Ljava/lang/String;Landroid/net/Uri;)V",
                &[JValue::Object(&j_action), JValue::Object(&uri)],
            )?
        } else {
            env.new_object(
                "android/content/Intent",
                "(Ljava/lang/String;)V",
                &[JValue::Object(&j_action)],
            )?
        };
        if new_task {
            let _ = env.call_method(
                &intent,
                "addFlags",
                "(I)Landroid/content/Intent;",
                &[JValue::Int(FLAG_ACTIVITY_NEW_TASK)],
            )?;
        }
        Ok(intent)
    }

    fn launch_settings_for_result(
        action: &str,
        data_uri: Option<&str>,
    ) -> Option<ActivityResultFuture> {
        with_android_context(|env, _context| {
            // Never set FLAG_ACTIVITY_NEW_TASK with startActivityForResult, or Android cancels
            // the result immediately before the user finishes in the settings activity.
            let intent = build_settings_intent(env, action, data_uri, false)?;
            Ok(
                Box::pin(nsh_android::activity::start_for_result(env, &intent))
                    as ActivityResultFuture,
            )
        })
    }

    fn launch_settings_detached(action: &str, data_uri: Option<&str>) -> bool {
        with_android_context(|env, context| {
            let intent = build_settings_intent(env, action, data_uri, true)?;
            if env
                .call_method(
                    context,
                    "startActivity",
                    "(Landroid/content/Intent;)V",
                    &[JValue::Object(&intent)],
                )
                .is_ok()
            {
                return Ok(true);
            }
            clear_jni_exception(env);
            Ok(false)
        })
        .unwrap_or(false)
    }

    pub(super) async fn request_ignore_battery_optimizations() -> bool {
        let pkg_uri = with_android_context(|env, context| {
            let pkg_obj = env
                .call_method(context, "getPackageName", "()Ljava/lang/String;", &[])?
                .l()?;
            if pkg_obj.is_null() {
                return Ok(String::new());
            }
            let pkg_jstr: &jni::objects::JString<'_> = (&pkg_obj).into();
            Ok(String::from(env.get_string(pkg_jstr)?))
        })
        .filter(|p| !p.is_empty())
        .map(|pkg| format!("package:{pkg}"));

        // Open standard system battery optimization & app details settings screens without using
        // restricted battery-exemption permissions or direct prompt intents.
        let mut candidates: Vec<(&str, Option<&str>)> = vec![(
            "android.settings.IGNORE_BATTERY_OPTIMIZATION_SETTINGS",
            None,
        )];
        if let Some(uri) = pkg_uri.as_deref() {
            candidates.push(("android.settings.APPLICATION_DETAILS_SETTINGS", Some(uri)));
        }

        for (action, uri) in candidates {
            if let Some(fut) = launch_settings_for_result(action, uri) {
                match fut.await {
                    Ok(_) => return true,
                    Err(
                        nsh_android::activity::ActivityError::NoActivity(_)
                        | nsh_android::activity::ActivityError::NotStarted,
                    ) => {
                        if launch_settings_detached(action, uri) {
                            return true;
                        }
                    }
                    Err(_) => {}
                }
            } else if launch_settings_detached(action, uri) {
                return true;
            }
        }
        false
    }

    pub(super) fn open_notification_settings() -> bool {
        with_android_context(|env, context| {
            let pkg_obj = env
                .call_method(context, "getPackageName", "()Ljava/lang/String;", &[])?
                .l()?;
            let action = env.new_string("android.settings.APP_NOTIFICATION_SETTINGS")?;
            let extra_key = env.new_string("android.provider.extra.APP_PACKAGE")?;
            let intent = env.new_object(
                "android/content/Intent",
                "(Ljava/lang/String;)V",
                &[JValue::Object(&action)],
            )?;
            let _ = env.call_method(
                &intent,
                "putExtra",
                "(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;",
                &[JValue::Object(&extra_key), JValue::Object(&pkg_obj)],
            )?;
            let _ = env.call_method(
                &intent,
                "addFlags",
                "(I)Landroid/content/Intent;",
                &[JValue::Int(FLAG_ACTIVITY_NEW_TASK)],
            )?;
            if env
                .call_method(
                    context,
                    "startActivity",
                    "(Landroid/content/Intent;)V",
                    &[JValue::Object(&intent)],
                )
                .is_ok()
            {
                return Ok(true);
            }
            if env.exception_check().unwrap_or(false) {
                let _ = env.exception_clear();
            }
            Ok(false)
        })
        .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_os = "android"))]
    #[test]
    fn android_clear_vpn_data_is_noop_on_non_android() {
        assert!(!android_clear_vpn_data());
    }
}
