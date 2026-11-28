//! Android `AdShieldVpnService` in-process JNI bridge, packet processor, and fallback state.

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
    JNIEnv, NativeMethod,
    objects::{JByteArray, JClass, JObject, JValue},
    strings::JNIString,
    sys::{jboolean, jbyteArray, jstring},
};
use tokio::{
    runtime::{Builder as RuntimeBuilder, Runtime},
    sync::watch,
};

use super::{
    ACTION_CLEAR_DATA, ACTION_START, ACTION_STOP, ACTION_UPDATE_BYPASS, ACTION_UPDATE_STATUS,
    VPN_SERVICE_CLASS, dispatch_vpn_service_intent, load_app_class, with_android_context,
};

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

pub(in crate::mobile_platform) fn register_live_resolver(resolver: Arc<DnsResolver>) {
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

pub(in crate::mobile_platform) fn subscribe_vpn_state() -> watch::Receiver<Option<bool>> {
    vpn_state_sender().subscribe()
}

pub(in crate::mobile_platform) fn is_vpn_running() -> bool {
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

pub(in crate::mobile_platform) fn vpn_subscriptions_dir() -> Option<std::path::PathBuf> {
    vpn_data_dir().map(|d| d.join("subscriptions"))
}

pub(in crate::mobile_platform) fn persist_vpn_fallback_state(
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
                if let Some(clean) = crate::state::safe_subscription_cache_stem(id)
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
        let preset = upstream_preset_by_id(&saved.upstream_id).unwrap_or(&UPSTREAM_PRESETS[0]);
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
        let preset = upstream_preset_by_id("cloudflare-doh").unwrap_or(&UPSTREAM_PRESETS[0]);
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

fn start_vpn_service_on_env<'local>(
    env: &mut JNIEnv<'local>,
    context: &JObject<'local>,
    bypass_packages: &[String],
    title: &str,
    body: &str,
) -> jni::errors::Result<bool> {
    ensure_vpn_natives_registered(env, context)?;
    dispatch_vpn_service_intent(
        env,
        context,
        ACTION_START,
        Some(bypass_packages),
        Some((title, body)),
        true,
    )?;
    Ok(true)
}

pub(in crate::mobile_platform) fn is_vpn_prepared() -> bool {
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

pub(in crate::mobile_platform) async fn prepare_and_start_vpn(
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

pub(in crate::mobile_platform) fn stop_vpn() -> bool {
    with_android_context(|env, context| {
        dispatch_vpn_service_intent(env, context, ACTION_STOP, None, None, false)?;
        VPN_ACTIVE.store(false, Ordering::Release);
        Ok(true)
    })
    .unwrap_or(false)
}

pub(in crate::mobile_platform) fn clear_vpn_data() -> bool {
    super::system_ui::clear_ongoing_status();
    if let Some(dir) = vpn_data_dir() {
        let _ = std::fs::remove_dir_all(dir);
    }
    with_android_context(|env, context| {
        dispatch_vpn_service_intent(env, context, ACTION_CLEAR_DATA, None, None, false)?;
        VPN_ACTIVE.store(false, Ordering::Release);
        Ok(true)
    })
    .unwrap_or(false)
}

pub(in crate::mobile_platform) fn update_vpn_bypass(bypass_packages: &[String]) -> bool {
    if !is_vpn_running() {
        return false;
    }
    with_android_context(|env, context| {
        dispatch_vpn_service_intent(
            env,
            context,
            ACTION_UPDATE_BYPASS,
            Some(bypass_packages),
            None,
            false,
        )?;
        Ok(true)
    })
    .unwrap_or(false)
}

pub(in crate::mobile_platform) fn update_vpn_status(title: &str, body: &str) -> bool {
    if !is_vpn_running() {
        return false;
    }
    with_android_context(|env, context| {
        dispatch_vpn_service_intent(
            env,
            context,
            ACTION_UPDATE_STATUS,
            None,
            Some((title, body)),
            false,
        )?;
        Ok(true)
    })
    .unwrap_or(false)
}
