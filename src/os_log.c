// Thin C wrapper around Apple's `os_log_with_type` macro so AdShield's
// `tracing` layer writes structured system logs directly into macOS Unified Logging
// (visible via Console.app and `log stream --predicate 'subsystem == "com.adshield.app"'`).
// Uses `%{private}s` so Apple Unified Logging never persists unredacted payloads.

#include <os/log.h>
#include <stdint.h>

__attribute__((visibility("hidden"))) void adshield_os_log_write(
    os_log_t log,
    uint8_t log_type,
    const char *message
) {
    os_log_with_type(log, (os_log_type_t)log_type, "%{private}s", message);
}
