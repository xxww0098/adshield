package com.adshield.app.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Non-root system-wide Android Encrypted DNS Privacy VPN Service.
 *
 * Creates a local TUN interface routing ONLY DNS traffic (`10.111.222.2/32` and `fd66::2/128`)
 * through the embedded Rust `adshield-ffi` engine so non-DNS app connections remain at native speed.
 *
 * All native engine creation, directory-based single-pass rule reloads, and teardown run off
 * Android's Main Thread on a dedicated serial [lifecycleExecutor] to prevent ANRs, while
 * `AdShieldNative.nativeShutdown` cancels in-flight Rust DNS lookups immediately prior to
 * draining workers and destroying the native handle.
 */
class AdShieldVpnService : VpnService() {
    companion object {
        private val running = AtomicBoolean(false)
        val isRunning: Boolean get() = running.get()
        private const val TAG = "AdShieldVpnService"
        private const val PREFS_NAME = "adshield_vpn_prefs"
        private const val CHANNEL_ID = "adshield_vpn_channel"
        private const val NOTIFICATION_ID = 1001

        const val ACTION_START = "com.adshield.app.vpn.START"
        const val ACTION_STOP = "com.adshield.app.vpn.STOP"
        const val ACTION_UPDATE_CONFIG = "com.adshield.app.vpn.UPDATE_CONFIG"
        const val ACTION_UPDATE_BYPASS = "com.adshield.app.vpn.UPDATE_BYPASS"
        const val ACTION_UPDATE_STATUS = "com.adshield.app.vpn.UPDATE_STATUS"
        const val ACTION_CLEAR_DATA = "com.adshield.app.vpn.CLEAR_DATA"
        const val EXTRA_STATE_DIR = "state_dir"
        const val EXTRA_BYPASS_PACKAGES = "bypass_packages"
        const val EXTRA_STATUS_TITLE = "status_title"
        const val EXTRA_STATUS_BODY = "status_body"

        private const val TUN_IPV4 = "10.111.222.1"
        private const val DNS_IPV4 = "10.111.222.2"
        private const val TUN_IPV6 = "fd66::1"
        private const val DNS_IPV6 = "fd66::2"
        private const val WORKER_POOL_SIZE = 4
        private const val MAX_QUEUED_PACKETS = 64
        private const val TEARDOWN_WAIT_SECONDS = 5L
        private const val STATS_NOTIFICATION_INTERVAL_MS = 3000L
    }

    // Owned exclusively by `lifecycleExecutor` so create/reload/shutdown/destroy never race.
    private var vpnInterface: ParcelFileDescriptor? = null
    private var appliedBypass = emptySet<String>()
    private var engineHandle: Long = 0L
    private var readerThread: Thread? = null
    private var packetExecutor: ExecutorService? = null
    private var activeSessionFlag: AtomicBoolean? = null

    private val lifecycleGeneration = AtomicInteger(0)
    private val lastStatsNotifyMs = AtomicLong(0L)
    private val lastNotifiedBlocked = AtomicLong(-1L)
    @Volatile
    private var statusTitle: String = "AdShield"
    @Volatile
    private var statusBody: String = "Local encrypted DNS privacy protection active"
    private val lifecycleExecutor: ExecutorService = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "AdShield-VPN-Lifecycle").apply { isDaemon = true }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                val gen = nextGeneration(stopped = true)
                enqueueLifecycle {
                    if (gen == lifecycleGeneration.get()) stopTunnelOnLifecycleThread()
                    finishIfCurrent(gen, startId)
                }
                return START_NOT_STICKY
            }
            ACTION_CLEAR_DATA -> {
                val gen = nextGeneration(stopped = true)
                enqueueLifecycle {
                    if (gen == lifecycleGeneration.get()) stopTunnelOnLifecycleThread()
                    clearLocalData()
                    finishIfCurrent(gen, startId)
                }
                return START_NOT_STICKY
            }
            ACTION_UPDATE_CONFIG -> {
                val stateDirPath = intent.getStringExtra(EXTRA_STATE_DIR)
                enqueueLifecycle {
                    reloadConfigOnLifecycleThread(stateDirPath, startId)
                }
                return if (running.get()) START_STICKY else START_NOT_STICKY
            }
            ACTION_UPDATE_BYPASS -> {
                val gen = lifecycleGeneration.get()
                val dir = intent.getStringExtra(EXTRA_STATE_DIR)
                val packages = intent.getStringArrayListExtra(EXTRA_BYPASS_PACKAGES)
                enqueueLifecycle {
                    if (gen == lifecycleGeneration.get()) {
                        if (running.get()) startTunnelOnLifecycleThread(dir, packages, gen, startId, bypassUpdate = true)
                        else stopSelf(startId)
                    }
                }
                return if (running.get()) START_STICKY else START_NOT_STICKY
            }
            ACTION_UPDATE_STATUS -> {
                val nextTitle = intent.getStringExtra(EXTRA_STATUS_TITLE)
                val nextBody = intent.getStringExtra(EXTRA_STATUS_BODY)
                if (!nextTitle.isNullOrBlank()) {
                    statusTitle = nextTitle
                }
                if (!nextBody.isNullOrBlank()) {
                    statusBody = nextBody
                }
                if (running.get()) {
                    updateForegroundNotification(statusTitle, statusBody)
                }
                return if (running.get()) START_STICKY else START_NOT_STICKY
            }
            else -> {
                val nextTitle = intent?.getStringExtra(EXTRA_STATUS_TITLE)
                val nextBody = intent?.getStringExtra(EXTRA_STATUS_BODY)
                if (!nextTitle.isNullOrBlank()) {
                    statusTitle = nextTitle
                }
                if (!nextBody.isNullOrBlank()) {
                    statusBody = nextBody
                }
                // Android O+ requires `startForeground(...)` synchronously in `onStartCommand`
                // whenever started via `startForegroundService(...)`.
                val gen = nextGeneration(stopped = false)
                startForegroundNotification()
                val stateDirPath = intent?.getStringExtra(EXTRA_STATE_DIR)
                val bypassPackages = intent?.getStringArrayListExtra(EXTRA_BYPASS_PACKAGES)
                enqueueLifecycle {
                    startTunnelOnLifecycleThread(stateDirPath, bypassPackages, gen, startId)
                }
                return START_STICKY
            }
        }
    }

    private fun nextGeneration(stopped: Boolean): Int = synchronized(lifecycleGeneration) {
        if (stopped) running.set(false)
        lifecycleGeneration.incrementAndGet()
    }

    private fun finishIfCurrent(generation: Int, startId: Int) = synchronized(lifecycleGeneration) {
        if (generation == lifecycleGeneration.get()) {
            removeForegroundNotification()
            if (startId > 0) stopSelf(startId) else if (startId == 0) stopSelf()
        }
    }

    override fun onRevoke() {
        val gen = nextGeneration(stopped = true)
        enqueueLifecycle {
            if (gen == lifecycleGeneration.get()) stopTunnelOnLifecycleThread()
            finishIfCurrent(gen, 0)
        }

    }

    override fun onDestroy() {
        val gen = nextGeneration(stopped = true)
        enqueueLifecycle {
            if (gen == lifecycleGeneration.get()) stopTunnelOnLifecycleThread()
            finishIfCurrent(gen, -1)
        }
        lifecycleExecutor.shutdown()
        super.onDestroy()
    }

    private fun enqueueLifecycle(task: () -> Unit) {
        if (lifecycleExecutor.isShutdown) return
        try {
            lifecycleExecutor.execute(task)
        } catch (_: RejectedExecutionException) {
            // Service is already shutting down.
        }
    }

    private fun resolveStateDir(stateDirPath: String?): File {
        return if (!stateDirPath.isNullOrEmpty()) {
            File(stateDirPath)
        } else {
            File(filesDir, AdShieldHostBridge.VPN_STATE_DIR_NAME)
        }
    }

    private fun buildInitConfigJson(stateDir: File, hasManifest: Boolean): String {
        val payload = JSONObject().apply {
            put("preload_defaults", !hasManifest)
            put("retain_export_metadata", false)
            put("query_logging_enabled", false)
        }
        val cfgFile = File(stateDir, "resolver-config.json")
        if (cfgFile.isFile) {
            try {
                val obj = JSONObject(cfgFile.readText(StandardCharsets.UTF_8))
                if (obj.has("protection_enabled")) {
                    payload.put("protection_enabled", obj.optBoolean("protection_enabled", true))
                }
                val blockMode = obj.optString("block_mode", "")
                if (blockMode.isNotEmpty()) {
                    payload.put("block_mode", blockMode)
                }
                if (obj.has("cname_uncloaking")) {
                    payload.put("cname_uncloaking", obj.optBoolean("cname_uncloaking", true))
                }
                if (obj.has("cache_enabled")) {
                    payload.put("cache_enabled", obj.optBoolean("cache_enabled", true))
                }
                val upstreamId = obj.optString("upstream_id", "").trim()
                if (upstreamId.isNotEmpty()) {
                    payload.put("upstream_id", upstreamId)
                }
                val customStamp = obj.optString("custom_sdns_stamp", "").trim()
                if (customStamp.isNotEmpty()) {
                    payload.put("custom_sdns_stamp", customStamp)
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed to pre-read resolver-config.json: ${e.javaClass.simpleName}")
            }
        }
        return payload.toString()
    }

    private fun loadPersistedBypassPackages(stateDir: File): List<String> {
        val file = File(stateDir, "bypass-packages.json")
        if (!file.isFile) return emptyList()
        return try {
            val arr = JSONArray(file.readText(StandardCharsets.UTF_8))
            buildList(arr.length()) {
                for (i in 0 until arr.length()) {
                    val pkg = arr.optString(i, "").trim()
                    if (pkg.isNotEmpty()) add(pkg)
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "Failed to read bypass-packages.json: ${e.javaClass.simpleName}")
            emptyList()
        }
    }

    private fun startTunnelOnLifecycleThread(
        stateDirPath: String?,
        bypassPackagesExtra: List<String>?,
        generation: Int,
        startId: Int,
        bypassUpdate: Boolean = false
    ) {
        if (lifecycleGeneration.get() != generation) {
            // Superseded by a newer START/STOP command already queued behind us.
            return
        }
        val stateDir = resolveStateDir(stateDirPath)
        val bypassPackages = bypassPackagesExtra ?: loadPersistedBypassPackages(stateDir)
        val builder = Builder()
            .setSession("AdShield Local DNS")
            .setMtu(1500)
            .addAddress(TUN_IPV4, 24)
            .addDnsServer(DNS_IPV4)
            .addRoute(DNS_IPV4, 32)
            .addAddress(TUN_IPV6, 126)
            .addDnsServer(DNS_IPV6)
            .addRoute(DNS_IPV6, 128)

        // Always bypass AdShield itself so upstream DoH/DoT/UDP sockets never loop into TUN.
        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: PackageManager.NameNotFoundException) {
            // Self package is guaranteed present.
        }

        val effectiveBypass = mutableSetOf<String>()
        for (entry in bypassPackages) {
            val pkg = entry.trim()
            if (pkg.isEmpty() || pkg == packageName || pkg in effectiveBypass) continue
            try {
                builder.addDisallowedApplication(pkg)
                effectiveBypass.add(pkg)
            } catch (_: PackageManager.NameNotFoundException) {
                Log.w(TAG, "Skipped one bypassed package (not installed)")
            }
        }

        if (bypassUpdate && effectiveBypass == appliedBypass) return
        stopTunnelOnLifecycleThread()

        val hasManifest = File(stateDir, "active-lists.json").isFile
        val initConfigJson = buildInitConfigJson(stateDir, hasManifest)

        val handle = AdShieldNative.nativeCreate(initConfigJson)
        if (handle == 0L) {
            Log.e(TAG, "Failed to initialize Rust AdShield engine")
            finishIfCurrent(generation, startId)
            return
        }

        if (stateDir.isDirectory) {
            val rc = AdShieldNative.nativeReloadFromDir(handle, stateDir.absolutePath)
            if (rc != 0) {
                Log.w(TAG, "Initial nativeReloadFromDir returned $rc")
            }
        }

        // Abort cleanly if a newer START/STOP arrived while loading rules off-thread.
        if (lifecycleGeneration.get() != generation) {
            AdShieldNative.nativeShutdown(handle)
            AdShieldNative.nativeDestroy(handle)
            return
        }

        val pfd = try { builder.establish() } catch (e: Exception) {
            Log.e(TAG, "VPN interface creation failed", e)
            null
        }
        val sessionActive = AtomicBoolean(true)
        val installed = synchronized(lifecycleGeneration) {
            if (pfd != null && lifecycleGeneration.get() == generation) {
                engineHandle = handle
                vpnInterface = pfd
                appliedBypass = effectiveBypass
                activeSessionFlag = sessionActive
                running.set(true)
                true
            } else false
        }
        if (pfd == null || !installed) {
            try { pfd?.close() } catch (e: IOException) { Log.e(TAG, "Closing stale VPN interface", e) }
            AdShieldNative.nativeShutdown(handle)
            AdShieldNative.nativeDestroy(handle)
            finishIfCurrent(generation, startId)
            return
        }

        val executor = ThreadPoolExecutor(
            WORKER_POOL_SIZE,
            WORKER_POOL_SIZE,
            0L,
            TimeUnit.MILLISECONDS,
            ArrayBlockingQueue(MAX_QUEUED_PACKETS),
            ThreadPoolExecutor.DiscardPolicy()
        )
        packetExecutor = executor

        readerThread = Thread(
            { runPacketLoop(pfd, handle, executor, sessionActive, generation) },
            "AdShield-TUN-Reader"
        ).apply {
            isDaemon = true
            start()
        }
    }

    private fun reloadConfigOnLifecycleThread(stateDirPath: String?, startId: Int) {
        val handle = engineHandle
        if (handle == 0L || !running.get()) {
            // Avoid leaving a zombie background service alive if the VPN was stopped or revoked.
            stopSelf(startId)
            return
        }
        val stateDir = resolveStateDir(stateDirPath)
        if (!stateDir.isDirectory) {
            return
        }
        val rc = AdShieldNative.nativeReloadFromDir(handle, stateDir.absolutePath)
        if (rc != 0) {
            Log.w(TAG, "Live nativeReloadFromDir failed with code $rc")
        }
    }

    private fun runPacketLoop(
        pfd: ParcelFileDescriptor,
        handle: Long,
        executor: ExecutorService,
        sessionActive: AtomicBoolean,
        generation: Int
    ) {
        try {
            val input = FileInputStream(pfd.fileDescriptor)
            val output = FileOutputStream(pfd.fileDescriptor)
            val sessionWriteLock = Any()
            val buffer = ByteArray(4096)

            while (sessionActive.get() && running.get()) {
                val read = try {
                    input.read(buffer)
                } catch (e: IOException) {
                    if (sessionActive.get()) {
                        Log.w(TAG, "TUN read closed: ${e.message}")
                    }
                    break
                }

                if (read < 0) {
                    // End-of-stream on TUN descriptor; exit loop instead of spinning.
                    break
                }
                if (read == 0) {
                    continue
                }

                val packet = buffer.copyOf(read)
                try {
                    executor.execute {
                        if (!sessionActive.get()) return@execute
                        try {
                            val reply = AdShieldNative.nativeProcessTunPacket(handle, packet)
                            if (reply != null && reply.isNotEmpty() && sessionActive.get()) {
                                synchronized(sessionWriteLock) {
                                    if (sessionActive.get()) {
                                        output.write(reply)
                                        output.flush()
                                    }
                                }
                                maybeRefreshStatsNotification(handle, sessionActive)
                            }
                        } catch (_: Exception) {
                            if (sessionActive.get()) {
                                Log.w(TAG, "Dropped DNS packet due to processing error")
                            }
                        }
                    }
                } catch (e: Exception) {
                    if (sessionActive.get()) {
                        Log.w(TAG, "Packet dispatch skipped: ${e.message}")
                    }
                }
            }
        } catch (t: Throwable) {
            if (sessionActive.get()) {
                Log.w(TAG, "TUN packet loop exited unexpectedly: ${t.javaClass.simpleName}")
            }
        } finally {
            if (sessionActive.compareAndSet(true, false)) {
                enqueueLifecycle {
                    handleUnexpectedTunnelExit(generation, sessionActive)
                }
            }
        }
    }

    private fun handleUnexpectedTunnelExit(generation: Int, sessionActive: AtomicBoolean) {
        if (activeSessionFlag !== sessionActive) {
            return
        }
        stopTunnelOnLifecycleThread()
        finishIfCurrent(generation, 0)
    }

    private fun stopTunnelOnLifecycleThread() {
        activeSessionFlag?.set(false)
        activeSessionFlag = null
        appliedBypass = emptySet()
        running.set(false)

        val handle = engineHandle
        engineHandle = 0L

        // 1. Cancel all in-flight Rust upstream DNS futures immediately so worker threads
        //    exit in milliseconds instead of waiting for upstream network timeouts.
        if (handle != 0L) {
            AdShieldNative.nativeShutdown(handle)
        }

        // 2. Close TUN FD to unblock any blocking `input.read(...)`.
        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }
        vpnInterface = null

        // 3. Join reader thread and drain worker pool BEFORE destroying the native Rust handle.
        val reader = readerThread
        readerThread = null
        var readerExited = true
        if (reader != null) {
            reader.interrupt()
            try {
                reader.join(TimeUnit.SECONDS.toMillis(TEARDOWN_WAIT_SECONDS))
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
            readerExited = !reader.isAlive
        }

        val pool = packetExecutor
        packetExecutor = null
        var poolTerminated = true
        if (pool != null) {
            pool.shutdownNow()
            poolTerminated = try {
                pool.awaitTermination(TEARDOWN_WAIT_SECONDS, TimeUnit.SECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                pool.isTerminated
            }
        }

        // 4. Destroy native Rust handle ONLY when every worker has genuinely exited (prevents UAF).
        if (handle != 0L) {
            if (readerExited && poolTerminated) {
                AdShieldNative.nativeDestroy(handle)
            } else {
                Log.e(
                    TAG,
                    "Skipping nativeDestroy to avoid UAF (readerExited=$readerExited, poolTerminated=$poolTerminated)"
                )
            }
        }


    }

    private fun removeForegroundNotification() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    private fun maybeRefreshStatsNotification(handle: Long, sessionActive: AtomicBoolean) {
        if (!sessionActive.get() || !running.get()) return
        val nowMs = SystemClock.elapsedRealtime()
        val prevMs = lastStatsNotifyMs.get()
        if (nowMs - prevMs < STATS_NOTIFICATION_INTERVAL_MS) return
        if (!lastStatsNotifyMs.compareAndSet(prevMs, nowMs)) return

        val statsJson = AdShieldNative.nativeStatsJson(handle) ?: return
        try {
            val obj = JSONObject(statsJson)
            val blocked = obj.optLong("blocked_queries", 0L)
            if (blocked == lastNotifiedBlocked.get()) return
            lastNotifiedBlocked.set(blocked)
            val savedBytes = obj.optLong("estimated_bytes_saved", 0L)
            val activeRules = obj.optLong("active_block_rules", 0L) + obj.optLong("active_allow_rules", 0L)
            val body = "↑ $blocked blocked · ↓ ${formatBytes(savedBytes)} · $activeRules rules"
            statusBody = body
            updateForegroundNotification(statusTitle, body)
        } catch (_: Exception) {
            // Best-effort live notification stats refresh.
        }
    }

    private fun formatBytes(bytes: Long): String {
        return when {
            bytes >= 1024L * 1024L * 1024L -> String.format("%.1f GB", bytes / (1024.0 * 1024.0 * 1024.0))
            bytes >= 1024L * 1024L -> String.format("%.1f MB", bytes / (1024.0 * 1024.0))
            bytes >= 1024L -> String.format("%.1f KB", bytes / 1024.0)
            else -> "$bytes B"
        }
    }

    private fun clearLocalData() {
        statusTitle = "AdShield"
        statusBody = "Local encrypted DNS privacy protection active"
        lastNotifiedBlocked.set(-1L)
        try {
            getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
                .edit()
                .clear()
                .apply()
        } catch (_: Exception) {
        }
        try {
            File(filesDir, AdShieldHostBridge.VPN_STATE_DIR_NAME).deleteRecursively()
        } catch (_: Exception) {
        }
        try {
            val manager = getSystemService(NotificationManager::class.java)
            manager?.cancel(NOTIFICATION_ID)
        } catch (_: Exception) {
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "AdShield Live Protection Status",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Ongoing local encrypted DNS protection status"
                setShowBadge(false)
                lockscreenVisibility = Notification.VISIBILITY_SECRET
            }
            val manager = getSystemService(NotificationManager::class.java)
            manager?.createNotificationChannel(channel)
        }
    }

    private fun buildForegroundNotification(title: String, body: String): Notification {
        ensureNotificationChannel()

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        val smallIcon = applicationInfo.icon.takeIf { it != 0 } ?: android.R.drawable.ic_lock_lock
        val piFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }

        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)?.apply {
            addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        if (launchIntent != null) {
            val contentPi = PendingIntent.getActivity(this, NOTIFICATION_ID, launchIntent, piFlags)
            builder.setContentIntent(contentPi)
        }

        return builder
            .setSmallIcon(smallIcon)
            .setContentTitle(title)
            .setContentText(body)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setAutoCancel(false)
            .setShowWhen(true)
            .setVisibility(Notification.VISIBILITY_SECRET)
            .setCategory(Notification.CATEGORY_SERVICE)
            .build()
    }

    private fun updateForegroundNotification(title: String, body: String) {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        manager.notify(NOTIFICATION_ID, buildForegroundNotification(title, body))
    }

    private fun startForegroundNotification() {
        val notification = buildForegroundNotification(statusTitle, statusBody)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }
}
