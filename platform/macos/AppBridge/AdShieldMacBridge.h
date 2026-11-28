#ifndef ADSHIELD_MAC_BRIDGE_H
#define ADSHIELD_MAC_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Probes whether the currently running macOS process meets all Apple Tier 1 prerequisites:
 *   1. Located inside `/Applications/AdShield.app`
 *   2. Embeds `Contents/Library/SystemExtensions`
 *   3. Signed with Hardened Runtime (`CS_RUNTIME`) and a non-empty Developer Team ID via `SecCodeCopySelf`
 *
 * Returns `true` only when all three checks succeed; local dev runs (`./dev.sh`, `cargo test`)
 * cleanly return `false` and fall back to Tier 3 zero-privilege desktop proxy mode.
 */
bool adshield_macos_probe_tier1_signing(void);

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
