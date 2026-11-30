//! Shared Android JNI context, intent dispatch, and class-loading primitives.

#[cfg(target_os = "android")]
pub(super) mod system_ui;
pub(super) mod vpn;

fn battery_settings_intents(package_uri: Option<&str>) -> Vec<(&'static str, Option<&str>)> {
    let mut intents = Vec::new();
    if let Some(uri) = package_uri {
        intents.push((
            "android.settings.VIEW_ADVANCED_POWER_USAGE_DETAIL",
            Some(uri),
        ));
        intents.push(("android.settings.APPLICATION_DETAILS_SETTINGS", Some(uri)));
    }
    intents.push((
        "android.settings.IGNORE_BATTERY_OPTIMIZATION_SETTINGS",
        None,
    ));
    intents
}

#[cfg(target_os = "android")]
use jni::{
    JNIEnv, JavaVM,
    objects::{JClass, JObject, JValue},
    sys::jobject,
};

#[cfg(target_os = "android")]
pub(super) const VPN_SERVICE_CLASS: &str = "com.adshield.app.vpn.AdShieldVpnService";
#[cfg(target_os = "android")]
pub(super) const ACTION_START: &str = "com.adshield.app.vpn.START";
#[cfg(target_os = "android")]
pub(super) const ACTION_STOP: &str = "com.adshield.app.vpn.STOP";
#[cfg(target_os = "android")]
pub(super) const ACTION_UPDATE_CONFIG: &str = "com.adshield.app.vpn.UPDATE_CONFIG";
#[cfg(target_os = "android")]
pub(super) const ACTION_UPDATE_STATUS: &str = "com.adshield.app.vpn.UPDATE_STATUS";
#[cfg(target_os = "android")]
pub(super) const ACTION_UPDATE_BYPASS: &str = "com.adshield.app.vpn.UPDATE_BYPASS";
#[cfg(target_os = "android")]
pub(super) const ACTION_CLEAR_DATA: &str = "com.adshield.app.vpn.CLEAR_DATA";
#[cfg(target_os = "android")]
pub(super) const EXTRA_BYPASS_PACKAGES: &str = "bypass_packages";
#[cfg(target_os = "android")]
pub(super) const EXTRA_STATUS_TITLE: &str = "status_title";
#[cfg(target_os = "android")]
pub(super) const EXTRA_STATUS_BODY: &str = "status_body";
#[cfg(target_os = "android")]
pub(super) const EXTRA_UPSTREAM_ID: &str = "upstream_id";
#[cfg(target_os = "android")]
pub(super) const EXTRA_CUSTOM_SDNS_STAMP: &str = "custom_sdns_stamp";

#[cfg(target_os = "android")]
pub(super) const FLAG_ACTIVITY_NEW_TASK: i32 = 0x1000_0000;
#[cfg(target_os = "android")]
pub(super) const FLAG_ACTIVITY_SINGLE_TOP: i32 = 0x2000_0000;

#[cfg(target_os = "android")]
pub(super) fn with_android_context<T>(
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
        clear_jni_exception(env);
        out
    });
    res.ok()
}

#[cfg(target_os = "android")]
pub(super) fn context_dir(method: &str) -> Option<std::path::PathBuf> {
    with_android_context(|env, context| {
        let files_dir = env
            .call_method(context, method, "()Ljava/io/File;", &[])?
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
        Ok((!s.is_empty()).then(|| std::path::PathBuf::from(s)))
    })
    .flatten()
}

#[cfg(target_os = "android")]
pub(super) fn clear_jni_exception(env: &mut JNIEnv<'_>) {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
}

#[cfg(target_os = "android")]
pub(super) fn sdk_int(env: &mut JNIEnv<'_>) -> i32 {
    env.get_static_field("android/os/Build$VERSION", "SDK_INT", "I")
        .and_then(|v| v.i())
        .unwrap_or(26)
}

#[cfg(target_os = "android")]
pub(super) fn load_app_class<'local>(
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

#[cfg(target_os = "android")]
pub(super) fn build_string_array_list<'local>(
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

#[cfg(target_os = "android")]
pub(super) fn put_string_extra<'local>(
    env: &mut JNIEnv<'local>,
    intent: &JObject<'local>,
    key: &str,
    val: &str,
) -> jni::errors::Result<()> {
    let j_key = env.new_string(key)?;
    let j_val = env.new_string(val)?;
    let _ = env.call_method(
        intent,
        "putExtra",
        "(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;",
        &[JValue::Object(&j_key), JValue::Object(&j_val)],
    )?;
    Ok(())
}

/// Canonical dispatcher for all `AdShieldVpnService` service intents (`START`, `STOP`,
/// `CLEAR_DATA`, `UPDATE_BYPASS`, `UPDATE_STATUS`, `UPDATE_CONFIG`).
#[cfg(target_os = "android")]
pub(super) fn dispatch_vpn_service_intent<'local>(
    env: &mut JNIEnv<'local>,
    context: &JObject<'local>,
    action: &str,
    bypass_packages: Option<&[String]>,
    status_copy: Option<(&str, &str)>,
    foreground: bool,
) -> jni::errors::Result<()> {
    dispatch_vpn_service_intent_full(
        env,
        context,
        action,
        bypass_packages,
        status_copy,
        None,
        foreground,
    )
}

#[cfg(target_os = "android")]
pub(super) fn dispatch_vpn_service_intent_full<'local>(
    env: &mut JNIEnv<'local>,
    context: &JObject<'local>,
    action: &str,
    bypass_packages: Option<&[String]>,
    status_copy: Option<(&str, &str)>,
    upstream_update: Option<(&str, Option<&str>)>,
    foreground: bool,
) -> jni::errors::Result<()> {
    let cls = load_app_class(env, context, VPN_SERVICE_CLASS)?;
    let intent = env.new_object(
        "android/content/Intent",
        "(Landroid/content/Context;Ljava/lang/Class;)V",
        &[JValue::Object(context), JValue::Object(&cls)],
    )?;
    let j_action = env.new_string(action)?;
    let _ = env.call_method(
        &intent,
        "setAction",
        "(Ljava/lang/String;)Landroid/content/Intent;",
        &[JValue::Object(&j_action)],
    )?;

    if let Some(packages) = bypass_packages {
        let k_bypass = env.new_string(EXTRA_BYPASS_PACKAGES)?;
        let j_bypass = build_string_array_list(env, packages)?;
        let _ = env.call_method(
            &intent,
            "putStringArrayListExtra",
            "(Ljava/lang/String;Ljava/util/ArrayList;)Landroid/content/Intent;",
            &[JValue::Object(&k_bypass), JValue::Object(&j_bypass)],
        )?;
    }

    if let Some((title, body)) = status_copy {
        put_string_extra(env, &intent, EXTRA_STATUS_TITLE, title)?;
        put_string_extra(env, &intent, EXTRA_STATUS_BODY, body)?;
    }

    if let Some((upstream_id, custom_sdns_stamp)) = upstream_update {
        put_string_extra(env, &intent, EXTRA_UPSTREAM_ID, upstream_id)?;
        put_string_extra(
            env,
            &intent,
            EXTRA_CUSTOM_SDNS_STAMP,
            custom_sdns_stamp.unwrap_or(""),
        )?;
    }

    let method = if foreground && sdk_int(env) >= 26 {
        "startForegroundService"
    } else {
        "startService"
    };
    let _ = env.call_method(
        context,
        method,
        "(Landroid/content/Intent;)Landroid/content/ComponentName;",
        &[JValue::Object(&intent)],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::battery_settings_intents;

    #[test]
    fn battery_settings_prefer_the_current_app_and_keep_an_unscoped_fallback() {
        let uri = Some("package:com.example.debug");
        let list = (
            "android.settings.IGNORE_BATTERY_OPTIMIZATION_SETTINGS",
            None,
        );
        assert_eq!(
            battery_settings_intents(uri),
            [
                ("android.settings.VIEW_ADVANCED_POWER_USAGE_DETAIL", uri),
                ("android.settings.APPLICATION_DETAILS_SETTINGS", uri),
                list,
            ]
        );
        assert_eq!(battery_settings_intents(None), [list]);
    }
}
