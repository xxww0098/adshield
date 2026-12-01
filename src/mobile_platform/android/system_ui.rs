//! Android Private DNS detection, ongoing status notifications, battery optimization,
//! and system settings activity launchers.

use std::{future::Future, pin::Pin};

use jni::{
    JNIEnv,
    objects::{JObject, JValue},
};

use super::{
    FLAG_ACTIVITY_NEW_TASK, FLAG_ACTIVITY_SINGLE_TOP, battery_settings_intents,
    clear_jni_exception, put_string_extra, sdk_int, with_android_context,
};

const STATUS_CHANNEL_ID: &str = "adshield_live_status";
const STATUS_NOTIFICATION_ID: i32 = 1002;
const IMPORTANCE_LOW: i32 = 2;
const VISIBILITY_SECRET: i32 = -1;
const PERMISSION_GRANTED: i32 = 0;
const PENDING_INTENT_FLAGS: i32 = 0x0C00_0000; // FLAG_UPDATE_CURRENT | FLAG_IMMUTABLE
const ANDROID_IC_DIALOG_INFO: i32 = 0x0108_009b;

fn connectivity_manager<'local>(
    env: &mut JNIEnv<'local>,
    context: &JObject<'_>,
) -> jni::errors::Result<JObject<'local>> {
    let name = env.new_string("connectivity")?;
    env.call_method(
        context,
        "getSystemService",
        "(Ljava/lang/String;)Ljava/lang/Object;",
        &[JValue::Object(&name)],
    )?
    .l()
}

/// Check before VpnService.prepare(), which can revoke a previously selected VPN.
pub(super) fn has_vpn_transport(
    env: &mut JNIEnv<'_>,
    context: &JObject<'_>,
) -> jni::errors::Result<bool> {
    let cm = connectivity_manager(env, context)?;
    let networks = env
        .call_method(&cm, "getAllNetworks", "()[Landroid/net/Network;", &[])?
        .l()?;
    let networks = jni::objects::JObjectArray::from(networks);
    let vpn = env
        .get_static_field("android/net/NetworkCapabilities", "TRANSPORT_VPN", "I")?
        .i()?;
    for index in 0..env.get_array_length(&networks)? {
        let network = env.get_object_array_element(&networks, index)?;
        let network = env.auto_local(network);
        let caps = env
            .call_method(
                &cm,
                "getNetworkCapabilities",
                "(Landroid/net/Network;)Landroid/net/NetworkCapabilities;",
                &[JValue::Object(&network)],
            )?
            .l()?;
        let caps = env.auto_local(caps);
        if !caps.is_null()
            && env
                .call_method(&caps, "hasTransport", "(I)Z", &[JValue::Int(vpn)])?
                .z()?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(in crate::mobile_platform) fn is_private_dns_active() -> Option<String> {
    with_android_context(|env, context| {
        if sdk_int(env) < 28 {
            return Ok(None);
        }
        let cm = connectivity_manager(env, context)?;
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

pub(in crate::mobile_platform) fn open_network_settings() -> bool {
    [
        "android.settings.WIRELESS_SETTINGS",
        "android.settings.SETTINGS",
    ]
    .into_iter()
    .any(|action| launch_settings_detached(action, None))
}

fn can_post_notifications(env: &mut JNIEnv<'_>, context: &JObject<'_>, nm: &JObject<'_>) -> bool {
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

pub(in crate::mobile_platform) fn show_ongoing_status(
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

pub(in crate::mobile_platform) fn clear_ongoing_status() {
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

pub(in crate::mobile_platform) fn is_ignoring_battery_optimizations() -> Option<bool> {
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

pub(in crate::mobile_platform) fn is_background_restricted() -> Option<bool> {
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

fn build_intent<'local>(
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

fn start_activity_detached<'local>(
    env: &mut JNIEnv<'local>,
    context: &JObject<'local>,
    intent: &JObject<'local>,
) -> bool {
    if env
        .call_method(
            context,
            "startActivity",
            "(Landroid/content/Intent;)V",
            &[JValue::Object(intent)],
        )
        .is_ok()
    {
        return true;
    }
    clear_jni_exception(env);
    false
}

fn launch_settings_for_result(
    action: &str,
    data_uri: Option<&str>,
) -> Option<ActivityResultFuture> {
    with_android_context(|env, _context| {
        // Never set FLAG_ACTIVITY_NEW_TASK with startActivityForResult, or Android cancels
        // the result immediately before the user finishes in the settings activity.
        let intent = build_intent(env, action, data_uri, false)?;
        Ok(Box::pin(nsh_android::activity::start_for_result(env, &intent)) as ActivityResultFuture)
    })
}

fn launch_settings_detached(action: &str, data_uri: Option<&str>) -> bool {
    with_android_context(|env, context| {
        let intent = build_intent(env, action, data_uri, true)?;
        Ok(start_activity_detached(env, context, &intent))
    })
    .unwrap_or(false)
}

/// Asks Android to show launcher apps and return the selected package without opening it.
pub(crate) async fn pick_bypass_app(
    title: &str,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    use nsh_android::activity::{RESULT_CANCELED, RESULT_OK, start_for_result};

    let pending = nsh_android::with_env(|env| {
        let launcher = build_intent(env, "android.intent.action.MAIN", None, false)?;
        let category = env.new_string("android.intent.category.LAUNCHER")?;
        env.call_method(
            &launcher,
            "addCategory",
            "(Ljava/lang/String;)Landroid/content/Intent;",
            &[JValue::Object(&category)],
        )?;
        let picker = build_intent(env, "android.intent.action.PICK_ACTIVITY", None, false)?;
        let key = env.new_string("android.intent.extra.INTENT")?;
        env.call_method(
            &picker,
            "putExtra",
            "(Ljava/lang/String;Landroid/os/Parcelable;)Landroid/content/Intent;",
            &[JValue::Object(&key), JValue::Object(&launcher)],
        )?;
        put_string_extra(env, &picker, "android.intent.extra.TITLE", title)?;
        Ok(Box::pin(start_for_result(env, &picker)) as ActivityResultFuture)
    })?;
    let result = pending.await?;
    match (result.code, result.data) {
        (RESULT_CANCELED, _) => Ok(None),
        (RESULT_OK, Some(intent)) => {
            let package = nsh_android::with_env(|env| {
                let component = env
                    .call_method(
                        intent.as_obj(),
                        "getComponent",
                        "()Landroid/content/ComponentName;",
                        &[],
                    )?
                    .l()?;
                let package = env
                    .call_method(component, "getPackageName", "()Ljava/lang/String;", &[])?
                    .l()?;
                Ok(String::from(env.get_string((&package).into())?))
            })?;
            Ok(Some(package))
        }
        _ => Err("Android returned no selected app".into()),
    }
}

pub(in crate::mobile_platform) async fn request_ignore_battery_optimizations() -> bool {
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

    for (action, uri) in battery_settings_intents(pkg_uri.as_deref()) {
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

pub(in crate::mobile_platform) fn open_notification_settings() -> bool {
    with_android_context(|env, context| {
        let pkg_obj = env
            .call_method(context, "getPackageName", "()Ljava/lang/String;", &[])?
            .l()?;
        let pkg = if pkg_obj.is_null() {
            String::new()
        } else {
            let pkg_jstr: &jni::objects::JString<'_> = (&pkg_obj).into();
            String::from(env.get_string(pkg_jstr)?)
        };
        let intent = build_intent(
            env,
            "android.settings.APP_NOTIFICATION_SETTINGS",
            None,
            true,
        )?;
        put_string_extra(env, &intent, "android.provider.extra.APP_PACKAGE", &pkg)?;
        Ok(start_activity_detached(env, context, &intent))
    })
    .unwrap_or(false)
}
