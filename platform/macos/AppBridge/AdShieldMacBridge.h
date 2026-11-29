#ifndef ADSHIELD_MAC_BRIDGE_H
#define ADSHIELD_MAC_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Probes whether the currently running macOS process meets Apple Tier 1 code-signing prerequisites:
 *   1. Located inside `/Applications/AdShield.app`
 *   2. Embeds `Contents/Library/SystemExtensions/com.adshield.app.network-extension.systemextension`
 *   3. Signed with Hardened Runtime (`CS_RUNTIME`) and a non-empty Developer Team ID via `SecCodeCopySelf`
 *
 * NOTE: Signing presence alone does NOT mean the System Extension is approved/active!
 * Always use `adshield_macos_probe_tier1_active()` before selecting Tier 1 over Tier 3.
 */
bool adshield_macos_probe_tier1_signing(void);

/*
 * Strict P0 safety gate for Tier 1 auto-selection:
 * Returns `true` ONLY when ALL of the following are verified simultaneously:
 *   1. `adshield_macos_probe_tier1_signing()` is `true`
 *   2. `NETransparentProxyManager` reports an enabled & active (`Connected` / `Connecting`)
 *      AdShield transparent proxy configuration for `com.adshield.app.network-extension`
 *   3. Live `NSXPCConnection` ping to `<TeamID>.com.adshield.app.netext` succeeds within 500ms.
 *
 * Prevents an unactivated signed `/Applications/AdShield.app` from ever hijacking Tier 3 desktop proxy.
 */
bool adshield_macos_probe_tier1_active(void);

/*
 * Submits an `OSSystemExtensionRequest` activation request for `com.adshield.app.network-extension`.
 * Returns:
 *   0  = activated immediately
 *   1  = awaiting user approval in System Settings -> Privacy & Security
 *  -1  = failed / unsupported / unsigned environment (details written to `err_buf` if provided)
 */
int adshield_macos_request_sysext_activation(char *err_buf, size_t err_cap);

/*
 * Configures and starts (`enable=true`) or stops (`enable=false`) the `NETransparentProxyManager`
 * session for `com.adshield.app.network-extension`.
 * Returns 0 on success, -1 on failure.
 */
int adshield_macos_configure_transparent_proxy(bool enable, char *err_buf, size_t err_cap);

/*
 * Sends JSON-encoded `ServiceConfig` + `HostNetworkContext` to the live SysExt over `NSXPCConnection`.
 * Returns 0 on success, -1 on failure.
 */
int adshield_macos_xpc_apply_config(
    const char *cfg_json,
    const char *host_ctx_json,
    char *err_buf,
    size_t err_cap
);

/*
 * Instructs the live SysExt over `NSXPCConnection` to verify and hot-reload a staged `ADSHSNAP` file.
 * Returns 0 on success, -1 on failure.
 */
int adshield_macos_xpc_reload_snapshot(
    const char *staged_path_utf8,
    char *err_buf,
    size_t err_cap
);

/*
 * Sends a stop command to the live SysExt over `NSXPCConnection` and stops the NE transparent proxy.
 * Returns 0 on success, -1 on failure.
 */
int adshield_macos_xpc_stop_protection(char *err_buf, size_t err_cap);

/*
 * Queries macOS `SCDynamicStore` (`State:/Network/Global/DNS`) for active non-loopback system DNS
 * servers and writes a JSON array string (e.g. `["192.168.1.1"]`) into `out_buf`.
 * Returns bytes written (excluding NUL), or 0 if unavailable.
 */
size_t adshield_macos_copy_system_dns_json(char *out_buf, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif /* ADSHIELD_MAC_BRIDGE_H */
