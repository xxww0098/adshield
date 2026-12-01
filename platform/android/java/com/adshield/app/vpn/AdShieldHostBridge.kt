package com.adshield.app.vpn

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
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
 * `vpn.setBypassApps`, `vpn.clearData`) from the Rust mobile UI to [AdShieldVpnService].
 *
 * All filter lists and resolver settings are written atomically to app-private storage
 * (`filesDir/adshield_vpn`) rather than passed through `Intent` extras, avoiding Android's
 * 1 MiB Binder `TransactionTooLargeException` limit for real-world filter lists.
 */
class AdShieldHostBridge(private val context: Context) {
    companion object {
        private const val TAG = "AdShieldHostBridge"
        private const val PREFS_NAME = "adshield_vpn_prefs"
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

    private val stateDir: File
        get() = File(context.filesDir, VPN_STATE_DIR_NAME)

    /**
     * Starts or stops [AdShieldVpnService]. Returns a non-null [Intent] if the host Activity
     * must first launch `VpnService.prepare(context)` to request user VPN consent.
     */
    fun setTunnelEnabled(enabled: Boolean): Intent? {
        if (!enabled) {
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

        if (AdShieldVpnService.isRunning) return null
        val connectivity = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        check(connectivity.allNetworks.none {
            connectivity.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        }) { "Another VPN is connected. If it uses Mihomo, select Use with my VPN on the Protection screen." }
        val prepareIntent = VpnService.prepare(context)
        if (prepareIntent != null) {
            return prepareIntent
        }

        sendBypassIntent(AdShieldVpnService.ACTION_START)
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
                    throw IOException("Failed to create VPN state directory")
                }
                val subsDir = File(dir, "subscriptions")
                if (!subsDir.exists() && !subsDir.mkdirs()) {
                    throw IOException("Failed to create subscriptions directory")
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
                Log.e(TAG, "Failed to persist VPN state: ${e.javaClass.simpleName}")
                return
            }
        }

        if (!AdShieldVpnService.isRunning) return
        val updateIntent = Intent(context, AdShieldVpnService::class.java).apply {
            action = AdShieldVpnService.ACTION_UPDATE_CONFIG
            putExtra(AdShieldVpnService.EXTRA_STATE_DIR, dir.absolutePath)
        }
        try {
            context.startService(updateIntent)
        } catch (e: IllegalStateException) {
            Log.w(TAG, "Deferred VPN config reload (service not running): ${e.javaClass.simpleName}")
        }
    }

    /** Persists the split-tunnel policy and sends it to the service to compare with the active tunnel. */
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
                Log.w(TAG, "Failed to persist bypass-packages.json: ${e.javaClass.simpleName}")
            }
        }
        try {
            sendBypassIntent(AdShieldVpnService.ACTION_UPDATE_BYPASS)
        } catch (e: IllegalStateException) {
            Log.w(TAG, "Deferred VPN bypass update: ${e.javaClass.simpleName}")
        }
    }

    /**
     * Forwards localized status text from `vpn.updateStatus` into the running [AdShieldVpnService]
     * foreground notification so the notification shade shows the active protection state.
     */
    fun updateStatusNotification(title: String, body: String, active: Boolean) {
        if (!AdShieldVpnService.isRunning || !active) return
        val statusIntent = Intent(context, AdShieldVpnService::class.java).apply {
            action = AdShieldVpnService.ACTION_UPDATE_STATUS
            putExtra(AdShieldVpnService.EXTRA_STATUS_TITLE, title)
            putExtra(AdShieldVpnService.EXTRA_STATUS_BODY, body)
        }
        try {
            context.startService(statusIntent)
        } catch (e: IllegalStateException) {
            Log.w(TAG, "Deferred VPN status notification update (service not running): ${e.javaClass.simpleName}")
        }
    }

    /**
     * Stops the VPN service (if active) and wipes persisted VPN preferences (`adshield_vpn_prefs`)
     * plus all cached filter/config files under `filesDir/adshield_vpn`.
     */
    fun clearLocalData() {
        synchronized(fileWriteLock) {
            bypassPackages = listOf("com.android.vending")
            try {
                context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                    .edit()
                    .clear()
                    .apply()
            } catch (_: Exception) {
            }
            try {
                stateDir.deleteRecursively()
            } catch (_: Exception) {
            }
        }
        val clearIntent = Intent(context, AdShieldVpnService::class.java).apply {
            action = AdShieldVpnService.ACTION_CLEAR_DATA
        }
        try {
            context.startService(clearIntent)
        } catch (_: IllegalStateException) {
            // Service not running; preferences and cached files are already removed above.
        }
    }

    /** Returns `true` when Android has exempted AdShield from Doze / battery optimization. */
    fun isIgnoringBatteryOptimizations(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return true
        val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return false
        return pm.isIgnoringBatteryOptimizations(context.packageName)
    }

    /** Builds the intent for AdShield's battery usage page, or App Info if unavailable. */
    fun createBatteryOptimizationIntent(): Intent {
        val intent = Intent(
            "android.settings.VIEW_ADVANCED_POWER_USAGE_DETAIL",
            Uri.fromParts("package", context.packageName, null)
        )
        if (intent.resolveActivity(context.packageManager) == null) {
            intent.action = Settings.ACTION_APPLICATION_DETAILS_SETTINGS
        }
        return intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }

    /** Builds a system Intent opening AdShield's Android notification channel settings screen. */
    fun createNotificationSettingsIntent(): Intent {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                .putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        } else {
            Intent(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.parse("package:${context.packageName}")
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }

    private fun sendBypassIntent(serviceAction: String) {
        val bypassSnapshot = synchronized(fileWriteLock) { ArrayList(bypassPackages) }
        val intent = Intent(context, AdShieldVpnService::class.java).apply {
            action = serviceAction
            putExtra(AdShieldVpnService.EXTRA_STATE_DIR, stateDir.absolutePath)
            putStringArrayListExtra(AdShieldVpnService.EXTRA_BYPASS_PACKAGES, bypassSnapshot)
        }
        if (serviceAction == AdShieldVpnService.ACTION_START && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(intent)
        } else {
            context.startService(intent)
        }
    }

    @Throws(IOException::class)
    private fun writeTextAtomically(target: File, content: String) {
        val parent = target.parentFile ?: throw IOException("Missing parent directory for ${target.name}")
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
                    throw IOException("Failed to replace existing file: ${target.name}")
                }
                if (!temp.renameTo(target)) {
                    throw IOException("Failed to rename temporary file to ${target.name}")
                }
            }
        } catch (e: Exception) {
            temp.delete()
            throw e
        }
    }
}
