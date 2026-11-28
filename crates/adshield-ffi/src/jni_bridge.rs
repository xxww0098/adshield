//! Android JNI bindings matching `com.adshield.app.vpn.AdShieldNative` (compiled with `jni 0.22`).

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
