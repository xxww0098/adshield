package com.adshield.app.vpn

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * Android Host Bridge connecting NSH host channel calls (`vpn.setEnabled`, `vpn.syncConfig`,
 * `vpn.setBypassApps`) from the Rust mobile UI to [AdShieldVpnService].
 *
 * All filter lists and resolver settings are written atomically to app-private storage
 * (`filesDir/adshield_vpn`) rather than passed through `Intent` extras, avoiding Android's
 * 1 MiB Binder `TransactionTooLargeException` limit for real-world filter lists.
 */
class AdShieldHostBridge(private val context: Context) {
    companion object {
        private const val TAG = "AdShieldHostBridge"
        const val VPN_STATE_DIR_NAME = "adshield_vpn"

        /**
         * Sanitizes a subscription `listId` to `[A-Za-z0-9_-]` matching Rust `adshield-ffi`
         * and Swift `AdShieldHostBridge`.
         */
        fun sanitizeListId(listId: String): String {
            val sb = StringBuilder(listId.length)
            var i = 0
            while (i < listId.length) {
                val cp = listId.codePointAt(i)
                val isSafe = (cp in '0'.code..'9'.code) ||
                    (cp in 'A'.code..'Z'.code) ||
                    (cp in 'a'.code..'z'.code) ||
                    cp == '-'.code ||
                    cp == '_'.code
                sb.append(if (isSafe) cp.toChar() else '_')
                i += Character.charCount(cp)
            }
            return sb.toString()
        }
    }

    private val fileWriteLock = Any()
    private var bypassPackages: List<String> = listOf("com.android.vending")
    @Volatile
    private var tunnelActive: Boolean = false

    private val stateDir: File
        get() = File(context.filesDir, VPN_STATE_DIR_NAME)

    /**
     * Starts or stops [AdShieldVpnService]. Returns a non-null [Intent] if the host Activity
     * must first launch `VpnService.prepare(context)` to request user VPN consent.
     */
    fun setTunnelEnabled(enabled: Boolean): Intent? {
        if (!enabled) {
            tunnelActive = false
            val stopIntent = Intent(context, AdShieldVpnService::class.java).apply {
                action = AdShieldVpnService.ACTION_STOP
            }
            try {
                context.startService(stopIntent)
            } catch (e: IllegalStateException) {
                Log.w(TAG, "Ignoring stopService while service is not running: ${e.message}")
            }
            return null
        }

        val prepareIntent = VpnService.prepare(context)
        if (prepareIntent != null) {
            return prepareIntent
        }

        startOrRestartService()
        return null
    }

    /**
     * Atomically writes updated resolver settings, user rules, and synced subscription payloads
     * to app-private storage and signals [AdShieldVpnService] to hot-reload via a lightweight Intent.
     */
    fun syncTunnelConfig(
        configJson: String,
        userRules: String,
        activeListIdsJson: String,
        subscriptionsJson: String
    ) {
        val dir = stateDir
        synchronized(fileWriteLock) {
            try {
                if (!dir.exists() && !dir.mkdirs()) {
                    throw IOException("Failed to create VPN state directory: ${dir.absolutePath}")
                }
                val subsDir = File(dir, "subscriptions")
                if (!subsDir.exists() && !subsDir.mkdirs()) {
                    throw IOException("Failed to create subscriptions directory: ${subsDir.absolutePath}")
                }

                // 1. Validate manifests and write subscription payloads atomically BEFORE
                //    updating `active-lists.json`. Any JSON or I/O failure aborts in the outer
                //    catch without corrupting `active-lists.json` or pruning existing files.
                val activeFilenames = mutableSetOf<String>()
                val activeArr = JSONArray(activeListIdsJson)
                for (i in 0 until activeArr.length()) {
                    val safeId = sanitizeListId(activeArr.optString(i, ""))
                    if (safeId.isNotEmpty()) {
                        activeFilenames.add("$safeId.txt")
                    }
                }

                val subsObj = JSONObject(subscriptionsJson)
                val keys = subsObj.keys()
                while (keys.hasNext()) {
                    val listId = keys.next()
                    val safeId = sanitizeListId(listId)
                    if (safeId.isEmpty()) continue
                    val body = subsObj.optString(listId, "")
                    val filename = "$safeId.txt"
                    activeFilenames.add(filename)
                    writeTextAtomically(File(subsDir, filename), body)
                }

                // 2. Write resolver config and user rules atomically.
                writeTextAtomically(File(dir, "resolver-config.json"), configJson)
                writeTextAtomically(File(dir, "user-rules.txt"), userRules)

                // 3. Commit `active-lists.json` last so `nativeReloadFromDir` sees a consistent snapshot.
                writeTextAtomically(File(dir, "active-lists.json"), activeListIdsJson)

                // 4. Prune orphaned `.txt` subscription files.
                subsDir.listFiles()?.forEach { file ->
                    if (file.isFile && file.name.endsWith(".txt") && !activeFilenames.contains(file.name)) {
                        file.delete()
                    }
                }
            } catch (e: Exception) {
                Log.e(TAG, "Failed to persist VPN state to ${dir.absolutePath}: ${e.message}")
                return
            }
        }

        if (!tunnelActive) return
        val updateIntent = Intent(context, AdShieldVpnService::class.java).apply {
            action = AdShieldVpnService.ACTION_UPDATE_CONFIG
            putExtra(AdShieldVpnService.EXTRA_STATE_DIR, dir.absolutePath)
        }
        try {
            context.startService(updateIntent)
        } catch (e: IllegalStateException) {
            Log.w(TAG, "Deferred VPN config reload (service not running): ${e.message}")
        }
    }

    /** Persists split-tunnel bypassed Android packages and restarts the VPN if currently running. */
    fun setBypassPackages(packages: List<String>) {
        val snapshot = packages.toList()
        val dir = stateDir
        synchronized(fileWriteLock) {
            bypassPackages = snapshot
            try {
                if (dir.exists() || dir.mkdirs()) {
                    val arr = JSONArray()
                    for (pkg in snapshot) {
                        arr.put(pkg)
                    }
                    writeTextAtomically(File(dir, "bypass-packages.json"), arr.toString())
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed to persist bypass-packages.json: ${e.message}")
            }
        }
        if (tunnelActive && VpnService.prepare(context) == null) {
            startOrRestartService()
        }
    }

    private fun startOrRestartService() {
        tunnelActive = true
        val bypassSnapshot = synchronized(fileWriteLock) { ArrayList(bypassPackages) }
        val intent = Intent(context, AdShieldVpnService::class.java).apply {
            action = AdShieldVpnService.ACTION_START
            putExtra(AdShieldVpnService.EXTRA_STATE_DIR, stateDir.absolutePath)
            putStringArrayListExtra(AdShieldVpnService.EXTRA_BYPASS_PACKAGES, bypassSnapshot)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(intent)
        } else {
            context.startService(intent)
        }
    }

    @Throws(IOException::class)
    private fun writeTextAtomically(target: File, content: String) {
        val parent = target.parentFile ?: throw IOException("Missing parent directory for $target")
        val temp = File.createTempFile(".adshield-", ".tmp", parent)
        try {
            temp.outputStream().use { out ->
                out.write(content.toByteArray(StandardCharsets.UTF_8))
                out.flush()
                try {
                    out.fd.sync()
                } catch (_: IOException) {
                    // Best-effort fsync.
                }
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                try {
                    Files.move(
                        temp.toPath(),
                        target.toPath(),
                        StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE
                    )
                    return
                } catch (_: Exception) {
                    // Fallback to non-atomic move/rename below if filesystem forbids ATOMIC_MOVE.
                }
            }
            if (!temp.renameTo(target)) {
                if (target.exists() && !target.delete()) {
                    throw IOException("Failed to replace existing file: $target")
                }
                if (!temp.renameTo(target)) {
                    throw IOException("Failed to rename $temp -> $target")
                }
            }
        } catch (e: Exception) {
            temp.delete()
            throw e
        }
    }
}
