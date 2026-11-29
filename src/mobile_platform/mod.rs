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

#[cfg(all(not(target_arch = "wasm32"), any(target_os = "android", test)))]
mod android;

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
        android::vpn::register_live_resolver(resolver);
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
        Some(android::vpn::subscribe_vpn_state())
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
        android::vpn::is_vpn_running()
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
        android::vpn::is_vpn_prepared()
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
    upstream_id: String,
    custom_sdns_stamp: Option<String>,
) -> Result<bool, String> {
    #[cfg(target_os = "android")]
    {
        android::vpn::prepare_and_start_vpn(
            bypass_packages,
            title,
            body,
            upstream_id,
            custom_sdns_stamp,
        )
        .await
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (
            bypass_packages,
            title,
            body,
            upstream_id,
            custom_sdns_stamp,
        );
        Ok(false)
    }
}

/// Stops `AdShieldVpnService` and tears down the local TUN interface.
#[must_use]
pub fn android_stop_vpn() -> bool {
    #[cfg(target_os = "android")]
    {
        android::vpn::stop_vpn()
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
        android::vpn::clear_vpn_data()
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
        android::vpn::update_vpn_bypass(bypass_packages)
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
        android::vpn::update_vpn_status(title, body)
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
    android::vpn::vpn_subscriptions_dir()
}

/// Persists compact Android VPN fallback config & user rules so `START_STICKY` background restarts
/// (when Android recreates `AdShieldVpnService` without launching UI) preserve user upstream DNS
/// (including optional `custom_sdns_stamp`), block mode, custom rules, and cached subscription payloads.
pub fn android_persist_vpn_fallback_state(
    upstream_id: &str,
    custom_sdns_stamp: Option<&str>,
    block_mode: adshield_dns::BlockMode,
    cname_uncloaking: bool,
    cache_enabled: bool,
    user_rules: &[String],
    active_list_ids: &[String],
) {
    #[cfg(target_os = "android")]
    android::vpn::persist_vpn_fallback_state(
        upstream_id,
        custom_sdns_stamp,
        block_mode,
        cname_uncloaking,
        cache_enabled,
        user_rules,
        active_list_ids,
    );
    #[cfg(not(target_os = "android"))]
    let _ = (
        upstream_id,
        custom_sdns_stamp,
        block_mode,
        cname_uncloaking,
        cache_enabled,
        user_rules,
        active_list_ids,
    );
}

/// Pushes updated upstream preset / optional `custom_sdns_stamp` to `AdShieldVpnService` so
/// `SharedPreferences` and any running Java/JNI VPN service stay synchronized.
#[must_use]
pub fn android_update_vpn_upstream(upstream_id: &str, custom_sdns_stamp: Option<&str>) -> bool {
    #[cfg(target_os = "android")]
    {
        android::vpn::update_vpn_upstream(upstream_id, custom_sdns_stamp)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (upstream_id, custom_sdns_stamp);
        false
    }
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
        android::system_ui::is_private_dns_active()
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
        if android::vpn::is_vpn_running() {
            android::system_ui::clear_ongoing_status();
            if android::vpn::update_vpn_status(title, body) {
                return true;
            }
        }
        android::system_ui::show_ongoing_status(title, body, channel_name, channel_desc)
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
        android::system_ui::clear_ongoing_status();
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
        android::system_ui::is_ignoring_battery_optimizations()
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
        android::system_ui::is_background_restricted()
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
        android::system_ui::request_ignore_battery_optimizations().await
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
        android::system_ui::open_notification_settings()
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
        android::system_ui::open_network_settings()
    }
    #[cfg(not(target_os = "android"))]
    {
        false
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
