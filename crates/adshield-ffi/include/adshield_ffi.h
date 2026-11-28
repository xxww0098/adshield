#ifndef ADSHIELD_FFI_H
#define ADSHIELD_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Opaque handle to a running AdShield DNS & filter engine. */
typedef struct AdShieldEngineHandle AdShieldEngineHandle;

/** Operation succeeded and produced output. */
#define ADSHIELD_OK 0
/** Packet was valid non-DNS traffic and intentionally ignored by the tunnel. */
#define ADSHIELD_IGNORED 1
/** A required pointer argument was NULL. */
#define ADSHIELD_ERR_NULL -1
/** A string argument was not valid UTF-8. */
#define ADSHIELD_ERR_UTF8 -2
/** Engine configuration, rule parsing, or DNS resolution failed. */
#define ADSHIELD_ERR_ENGINE -3
/** Output buffer was too small; *out_written contains the required capacity. */
#define ADSHIELD_ERR_BUFFER_TOO_SMALL -4
/** Engine shutdown was requested and the in-flight operation was cancelled immediately. */
#define ADSHIELD_ERR_SHUTDOWN -5
/** An unexpected Rust panic was caught at the FFI boundary. */
#define ADSHIELD_ERR_PANIC -99

/**
 * Creates a new AdShield engine.
 * `config_json` may be NULL for defaults, or a UTF-8 JSON object:
 * `{"protection_enabled":true,"block_mode":"NullIp","cname_uncloaking":true,"cache_enabled":true,"query_logging_enabled":false,"upstream_id":"cloudflare-doh","retain_export_metadata":true}`.
 *
 * The engine starts with 0 built-in filter rules (pure BYOL mode) so encrypted DNS forwarding
 * works cleanly immediately; load user-synced subscription lists and custom rules via
 * `adshield_engine_reload_from_dir`, `adshield_engine_load_rules`, or `adshield_engine_set_user_rules`.
 *
 * Tunnel extensions (iOS `NEPacketTunnelProvider`, Android `VpnService`) should pass
 * `"retain_export_metadata":false` (which also defaults `"query_logging_enabled"` to `false`
 * so headless tunnels never buffer queried domains in RAM) to stay well under iOS's 15 MiB ceiling.
 *
 * Returns NULL on failure. Free with `adshield_engine_free`.
 */
AdShieldEngineHandle *adshield_engine_new(const char *config_json);

/**
 * Signals immediate cancellation of all in-flight DNS lookups so tunnel teardown completes
 * without waiting for upstream network timeouts. Safe to call concurrently before `adshield_engine_free`.
 */
int32_t adshield_engine_shutdown(AdShieldEngineHandle *handle);

/** Frees an engine handle previously returned by `adshield_engine_new`. NULL is a safe no-op. */
void adshield_engine_free(AdShieldEngineHandle *handle);

/**
 * Atomically reloads `resolver-config.json`, `user-rules.txt`, `active-lists.json`, and
 * `subscriptions/<safe_id>.txt` from `dir_path` in a single filter-engine compilation pass.
 *
 * On error (missing directory, invalid JSON, or invalid user regex), previously active rules
 * and resolver settings remain untouched.
 */
int32_t adshield_engine_reload_from_dir(
    AdShieldEngineHandle *handle,
    const char *dir_path
);

/** Replaces or adds a named subscription list and recompiles the filter trie atomically. */
int32_t adshield_engine_load_rules(
    AdShieldEngineHandle *handle,
    const char *list_id,
    const char *rules_text
);

/** Removes a named subscription list (e.g. when disabled in settings) and recompiles atomically. */
int32_t adshield_engine_remove_rules(
    AdShieldEngineHandle *handle,
    const char *list_id
);

/** Replaces user custom rules (`@@||allow^` / `||block^`) and recompiles the filter trie. */
int32_t adshield_engine_set_user_rules(
    AdShieldEngineHandle *handle,
    const char *rules_text
);

/**
 * Updates resolver settings (`protection_enabled`, `block_mode`, `cname_uncloaking`,
 * `cache_enabled`, `query_logging_enabled`, `upstream_id`) live from a UTF-8 JSON object
 * without restarting the tunnel.
 */
int32_t adshield_engine_update_config(
    AdShieldEngineHandle *handle,
    const char *config_json
);

/** Enables (`enabled != 0`) or pauses (`enabled == 0`) DNS privacy-filtering protection. */
int32_t adshield_engine_set_protection_enabled(
    AdShieldEngineHandle *handle,
    uint8_t enabled
);

/**
 * Processes a raw IPv4/IPv6 TUN packet from iOS NEPacketTunnelProvider or Android VpnService.
 *
 * Returns:
 * - `ADSHIELD_OK` (0): DNS reply written to `out_buf` (`*out_written` bytes).
 * - `ADSHIELD_IGNORED` (1): Non-DNS/non-UDP packet; `*out_written` set to 0.
 * - `ADSHIELD_ERR_BUFFER_TOO_SMALL` (-4): `*out_written` set to required byte length.
 * - Negative error code on failure.
 */
int32_t adshield_engine_process_tun_packet(
    AdShieldEngineHandle *handle,
    const uint8_t *packet_ptr,
    size_t packet_len,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_written
);

/**
 * Evaluates a single domain locally and returns a newly allocated UTF-8 JSON string.
 * Free the returned string with `adshield_string_free`. Returns NULL on error.
 */
char *adshield_engine_evaluate_domain_json(
    AdShieldEngineHandle *handle,
    const char *domain,
    uint16_t record_type
);

/**
 * Compiles active filter rules into Apple Safari Content Blocker JSON.
 * Free the returned string with `adshield_string_free`. Returns NULL on error.
 */
char *adshield_engine_export_safari_json(
    AdShieldEngineHandle *handle,
    size_t max_rules
);

/**
 * Returns traffic and filter statistics as a newly allocated UTF-8 JSON string.
 * Free the returned string with `adshield_string_free`. Returns NULL on error.
 */
char *adshield_engine_stats_json(AdShieldEngineHandle *handle);

/** Frees a NUL-terminated string previously returned by this library. NULL is a safe no-op. */
void adshield_string_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* ADSHIELD_FFI_H */
