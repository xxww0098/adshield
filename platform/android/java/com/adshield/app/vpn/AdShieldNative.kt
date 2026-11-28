package com.adshield.app.vpn

/**
 * JNI bridge to the Rust `adshield-ffi` shared library (`libadshield_ffi.so`).
 *
 * `@JvmStatic` ensures JNI static method signatures (`JClass`) matching
 * `crates/adshield-ffi/src/lib.rs` (`jni_bridge`).
 */
object AdShieldNative {
    init {
        System.loadLibrary("adshield_ffi")
    }

    /** Creates an opaque native engine handle (returns 0 on failure). */
    @JvmStatic
    external fun nativeCreate(configJson: String?): Long

    /**
     * Signals immediate cancellation of all in-flight DNS lookups so tunnel teardown exits
     * without waiting for upstream timeouts. Call before joining workers and calling [nativeDestroy].
     */
    @JvmStatic
    external fun nativeShutdown(handle: Long): Int

    /** Frees an opaque engine handle created by [nativeCreate]. */
    @JvmStatic
    external fun nativeDestroy(handle: Long)

    /**
     * Atomically reloads `resolver-config.json`, `user-rules.txt`, `active-lists.json`, and
     * `subscriptions/<safe_id>.txt` from [dirPath] in a single filter-engine compilation pass.
     */
    @JvmStatic
    external fun nativeReloadFromDir(handle: Long, dirPath: String): Int

    /** Enables (`true`) or pauses (`false`) local DNS privacy protection. */
    @JvmStatic
    external fun nativeSetProtectionEnabled(handle: Long, enabled: Boolean): Int

    /** Updates resolver configuration (`block_mode`, `upstream_id`, `cname_uncloaking`, etc.) live. */
    @JvmStatic
    external fun nativeUpdateConfig(handle: Long, configJson: String): Int

    /** Loads or replaces a named subscription rule list and recompiles atomically. */
    @JvmStatic
    external fun nativeLoadRules(handle: Long, listId: String, rulesText: String): Int

    /** Removes a disabled subscription rule list and recompiles atomically. */
    @JvmStatic
    external fun nativeRemoveRules(handle: Long, listId: String): Int

    /** Replaces user custom allow/block rules and recompiles atomically. */
    @JvmStatic
    external fun nativeSetUserRules(handle: Long, rulesText: String): Int

    /**
     * Processes a raw IPv4/IPv6 TUN packet read from `VpnService`.
     * Returns synthesized DNS reply IP packet bytes, or an empty/null array for non-DNS packets.
     */
    @JvmStatic
    external fun nativeProcessTunPacket(handle: Long, packet: ByteArray): ByteArray?

    /** Returns live traffic and filter statistics as a JSON string, or null on error. */
    @JvmStatic
    external fun nativeStatsJson(handle: Long): String?
}
