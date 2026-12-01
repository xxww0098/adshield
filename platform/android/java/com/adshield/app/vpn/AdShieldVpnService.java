package com.adshield.app.vpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.util.Log;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Non-root system-wide Android Encrypted DNS Privacy VPN Service packaged directly into AdShield's
 * NSH Android APK via {@code nsh.json android.libraries} and {@code android.application}.
 *
 * <p>Routes ONLY local virtual DNS traffic ({@code 10.111.222.2/32}, {@code 10.111.222.3/32},
 * {@code fd66::2/128}, {@code fd66::3/128}) through AdShield's in-process Rust {@code libnsh.so}
 * {@code DnsResolver} so non-DNS app connections remain at native speed while DNS queries are
 * filtered locally on-device against configured privacy and tracker rules.
 */
public final class AdShieldVpnService extends VpnService {
    private static final String TAG = "AdShieldVpnService";
    private static final String PREFS_NAME = "adshield_vpn_prefs";
    private static final String VPN_STATE_DIR_NAME = "adshield_vpn";
    private static final String PREF_BYPASS_PACKAGES = "bypass_packages";
    private static final String PREF_STATUS_TITLE = "status_title";
    private static final String PREF_STATUS_BODY = "status_body";
    private static final String PREF_UPSTREAM_ID = "upstream_id";
    private static final String PREF_CUSTOM_SDNS_STAMP = "custom_sdns_stamp";

    public static final String CHANNEL_ID = "adshield_vpn_channel";
    public static final int NOTIFICATION_ID = 1001;

    public static final String ACTION_START = "com.adshield.app.vpn.START";
    public static final String ACTION_STOP = "com.adshield.app.vpn.STOP";
    public static final String ACTION_UPDATE_CONFIG = "com.adshield.app.vpn.UPDATE_CONFIG";
    public static final String ACTION_UPDATE_STATUS = "com.adshield.app.vpn.UPDATE_STATUS";
    public static final String ACTION_UPDATE_BYPASS = "com.adshield.app.vpn.UPDATE_BYPASS";
    public static final String ACTION_CLEAR_DATA = "com.adshield.app.vpn.CLEAR_DATA";

    public static final String EXTRA_BYPASS_PACKAGES = "bypass_packages";
    public static final String EXTRA_STATUS_TITLE = "status_title";
    public static final String EXTRA_STATUS_BODY = "status_body";
    public static final String EXTRA_UPSTREAM_ID = "upstream_id";
    public static final String EXTRA_CUSTOM_SDNS_STAMP = "custom_sdns_stamp";

    private static final String TUN_IPV4 = "10.111.222.1";
    private static final String DNS_IPV4_PRIMARY = "10.111.222.2";
    private static final String DNS_IPV4_SECONDARY = "10.111.222.3";
    private static final String TUN_IPV6 = "fd66::1";
    private static final String DNS_IPV6_PRIMARY = "fd66::2";
    private static final String DNS_IPV6_SECONDARY = "fd66::3";

    private static final int WORKER_POOL_SIZE = 4;
    private static final int MAX_QUEUED_PACKETS = 128;
    private static final long TEARDOWN_WAIT_SECONDS = 4L;
    private static final long STATS_NOTIFICATION_INTERVAL_MS = 3000L;

    private static final boolean NATIVE_LOADED;

    static {
        boolean loaded = false;
        try {
            System.loadLibrary("nsh");
            loaded = true;
        } catch (UnsatisfiedLinkError e) {
            Log.e(TAG, "Failed to load libnsh.so for AdShieldVpnService", e);
        }
        NATIVE_LOADED = loaded;
    }

    private static native void nativeEnsureEngineReady();
    private static native void nativeApplyUpstreamConfig(String upstreamId, String customSdnsStamp);
    private static native byte[] nativeProcessTunPacket(byte[] packet);
    private static native String nativeGetStatsSummary();
    private static native void nativeOnVpnStateChanged(boolean active);

    // Owned exclusively by `lifecycleExecutor` so start/restart/stop never race.
    private ParcelFileDescriptor vpnInterface;
    private Set<String> appliedBypass = Collections.emptySet();
    private Thread readerThread;
    private ExecutorService packetExecutor;
    private AtomicBoolean activeSessionFlag;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicInteger lifecycleGeneration = new AtomicInteger(0);
    private final AtomicLong lastStatsNotifyMs = new AtomicLong(0L);
    private volatile String statusTitle = "AdShield";
    private volatile String statusBody = "Local encrypted DNS privacy protection active";

    private final ExecutorService lifecycleExecutor = Executors.newSingleThreadExecutor(
            new ThreadFactory() {
                @Override
                public Thread newThread(Runnable r) {
                    Thread t = new Thread(r, "AdShield-VPN-Lifecycle");
                    t.setDaemon(true);
                    return t;
                }
            }
    );

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START;

        if (ACTION_STOP.equals(action)) {
            final int gen = nextGeneration(true);
            enqueueLifecycle(new Runnable() {
                @Override
                public void run() {
                    if (gen == lifecycleGeneration.get()) stopTunnelOnLifecycleThread();
                    finishIfCurrent(gen, startId, false);
                }
            });
            return START_NOT_STICKY;
        }

        if (ACTION_CLEAR_DATA.equals(action)) {
            final int gen = nextGeneration(true);
            enqueueLifecycle(new Runnable() {
                @Override
                public void run() {
                    if (gen == lifecycleGeneration.get()) stopTunnelOnLifecycleThread();
                    clearLocalData();
                    finishIfCurrent(gen, startId, false);
                }
            });
            return START_NOT_STICKY;
        }

        if (ACTION_UPDATE_CONFIG.equals(action)) {
            final String[] upstreamPair = extractAndPersistUpstreamConfig(intent);
            if (!running.get()) {
                stopSelf(startId);
                return START_NOT_STICKY;
            }
            enqueueLifecycle(new Runnable() {
                @Override
                public void run() {
                    safeApplyUpstreamConfig(upstreamPair[0], upstreamPair[1]);
                }
            });
            return START_STICKY;
        }

        if (ACTION_UPDATE_STATUS.equals(action)) {
            applyStatusExtras(intent);
            if (running.get()) {
                updateForegroundNotification(statusTitle, statusBody);
            }
            return running.get() ? START_STICKY : START_NOT_STICKY;
        }

        if (ACTION_UPDATE_BYPASS.equals(action)) {
            final List<String> bypass = extractAndPersistBypassPackages(intent);
            final String[] upstreamPair = extractAndPersistUpstreamConfig(intent);
            final int gen = lifecycleGeneration.get();
            enqueueLifecycle(() -> {
                if (gen != lifecycleGeneration.get()) return;
                if (running.get()) {
                    startTunnelOnLifecycleThread(bypass, upstreamPair[0], upstreamPair[1], gen, startId, true);
                } else {
                    stopSelf(startId);
                }
            });
            return running.get() ? START_STICKY : START_NOT_STICKY;
        }

        // ACTION_START or sticky OS restart (intent == null):
        // Android O+ requires `startForeground(...)` synchronously inside `onStartCommand`.
        final int gen = nextGeneration(false);
        loadPersistedStatusFallback();
        applyStatusExtras(intent);
        startForegroundNotification();

        final List<String> bypass = extractAndPersistBypassPackages(intent);
        final String[] upstreamPair = extractAndPersistUpstreamConfig(intent);
        enqueueLifecycle(new Runnable() {
            @Override
            public void run() {
                startTunnelOnLifecycleThread(bypass, upstreamPair[0], upstreamPair[1], gen, startId, false);
            }
        });
        return START_STICKY;
    }

    @Override
    public void onRevoke() {
        final int gen = nextGeneration(true);
        enqueueLifecycle(new Runnable() {
            @Override
            public void run() {
                if (gen == lifecycleGeneration.get()) stopTunnelOnLifecycleThread();
                finishIfCurrent(gen, 0, false);
            }
        });

    }

    @Override
    public void onDestroy() {
        final int gen = nextGeneration(true);
        enqueueLifecycle(new Runnable() {
            @Override
            public void run() {
                if (gen == lifecycleGeneration.get()) stopTunnelOnLifecycleThread();
                finishIfCurrent(gen, -1, false);
            }
        });
        lifecycleExecutor.shutdown();
        super.onDestroy();
    }

    private int nextGeneration(boolean stopped) {
        synchronized (lifecycleGeneration) {
            int next = lifecycleGeneration.incrementAndGet();
            if (stopped) {
                running.set(false);
                notifyNativeState(false);
            }
            return next;
        }
    }

    private void finishIfCurrent(int generation, int startId, boolean failedToStart) {
        synchronized (lifecycleGeneration) {
            if (generation != lifecycleGeneration.get()) return;
            if (failedToStart) {
                running.set(false);
                notifyNativeState(false);
            }
            removeForegroundNotification();
            if (startId > 0) stopSelf(startId);
            if (startId == 0) stopSelf();
        }
    }

    private void enqueueLifecycle(Runnable task) {
        if (lifecycleExecutor.isShutdown()) {
            return;
        }
        try {
            lifecycleExecutor.execute(task);
        } catch (RejectedExecutionException ignored) {
            // Service is already shutting down.
        }
    }

    private void loadPersistedStatusFallback() {
        try {
            SharedPreferences prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE);
            String savedTitle = prefs.getString(PREF_STATUS_TITLE, null);
            String savedBody = prefs.getString(PREF_STATUS_BODY, null);
            if (savedTitle != null && !savedTitle.isEmpty()) {
                statusTitle = savedTitle;
            }
            if (savedBody != null && !savedBody.isEmpty()) {
                statusBody = savedBody;
            }
        } catch (Exception ignored) {
        }
    }

    private void applyStatusExtras(Intent intent) {
        if (intent == null) {
            return;
        }
        String nextTitle = intent.getStringExtra(EXTRA_STATUS_TITLE);
        String nextBody = intent.getStringExtra(EXTRA_STATUS_BODY);
        boolean updated = false;
        if (nextTitle != null && !nextTitle.trim().isEmpty()) {
            statusTitle = nextTitle;
            updated = true;
        }
        if (nextBody != null && !nextBody.trim().isEmpty()) {
            statusBody = nextBody;
            updated = true;
        }
        if (updated) {
            try {
                getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
                        .edit()
                        .putString(PREF_STATUS_TITLE, statusTitle)
                        .putString(PREF_STATUS_BODY, statusBody)
                        .apply();
            } catch (Exception ignored) {
            }
        }
    }

    private List<String> extractAndPersistBypassPackages(Intent intent) {
        if (intent != null && intent.hasExtra(EXTRA_BYPASS_PACKAGES)) {
            ArrayList<String> list = intent.getStringArrayListExtra(EXTRA_BYPASS_PACKAGES);
            List<String> clean = new ArrayList<>();
            if (list != null) {
                for (String pkg : list) {
                    if (pkg != null) {
                        String trimmed = pkg.trim();
                        if (!trimmed.isEmpty()) {
                            clean.add(trimmed);
                        }
                    }
                }
            }
            try {
                getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
                        .edit()
                        .putStringSet(PREF_BYPASS_PACKAGES, new HashSet<>(clean))
                        .apply();
            } catch (Exception ignored) {
            }
            return clean;
        }

        try {
            Set<String> saved = getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
                    .getStringSet(PREF_BYPASS_PACKAGES, null);
            if (saved != null) {
                return new ArrayList<>(saved);
            }
        } catch (Exception ignored) {
        }
        return Collections.singletonList("com.android.vending");
    }

    private String[] extractAndPersistUpstreamConfig(Intent intent) {
        String upstreamId = null;
        String customSdnsStamp = null;
        try {
            SharedPreferences prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE);
            upstreamId = prefs.getString(PREF_UPSTREAM_ID, null);
            customSdnsStamp = prefs.getString(PREF_CUSTOM_SDNS_STAMP, null);
            boolean updated = false;
            if (intent != null && intent.hasExtra(EXTRA_UPSTREAM_ID)) {
                String nextId = intent.getStringExtra(EXTRA_UPSTREAM_ID);
                upstreamId = nextId != null && !nextId.trim().isEmpty() ? nextId.trim() : null;
                updated = true;
            }
            if (intent != null && intent.hasExtra(EXTRA_CUSTOM_SDNS_STAMP)) {
                String nextStamp = intent.getStringExtra(EXTRA_CUSTOM_SDNS_STAMP);
                customSdnsStamp = nextStamp != null && !nextStamp.trim().isEmpty() ? nextStamp.trim() : null;
                updated = true;
            }
            if (updated) {
                prefs.edit()
                        .putString(PREF_UPSTREAM_ID, upstreamId)
                        .putString(PREF_CUSTOM_SDNS_STAMP, customSdnsStamp)
                        .apply();
            }
        } catch (Exception ignored) {
        }
        return new String[]{upstreamId, customSdnsStamp};
    }

    private void safeApplyUpstreamConfig(String upstreamId, String customSdnsStamp) {
        if (!NATIVE_LOADED) {
            return;
        }
        if ((upstreamId == null || upstreamId.isEmpty())
                && (customSdnsStamp == null || customSdnsStamp.isEmpty())) {
            return;
        }
        try {
            nativeApplyUpstreamConfig(upstreamId, customSdnsStamp);
        } catch (Throwable t) {
            Log.w(TAG, "nativeApplyUpstreamConfig failed");
        }
    }

    private void startTunnelOnLifecycleThread(
            List<String> bypassPackages,
            String upstreamId,
            String customSdnsStamp,
            int generation,
            int startId,
            boolean bypassUpdate
    ) {
        if (lifecycleGeneration.get() != generation) {
            return;
        }
        Builder builder = new Builder()
                .setSession("AdShield")
                .setMtu(1500)
                .setBlocking(true)
                .addAddress(TUN_IPV4, 24)
                .addDnsServer(DNS_IPV4_PRIMARY)
                .addDnsServer(DNS_IPV4_SECONDARY)
                .addRoute(DNS_IPV4_PRIMARY, 32)
                .addRoute(DNS_IPV4_SECONDARY, 32);

        // Configure IPv6 DNS interception best-effort so IPv4-only kernels still establish cleanly.
        try {
            builder.addAddress(TUN_IPV6, 126)
                    .addDnsServer(DNS_IPV6_PRIMARY)
                    .addDnsServer(DNS_IPV6_SECONDARY)
                    .addRoute(DNS_IPV6_PRIMARY, 128)
                    .addRoute(DNS_IPV6_SECONDARY, 128);
        } catch (Exception e) {
            Log.w(TAG, "IPv6 TUN route setup skipped: " + e.getMessage());
        }

        if (Build.VERSION.SDK_INT >= 29) {
            try {
                builder.setMetered(false);
            } catch (Exception ignored) {
            }
        }

        // Always exclude AdShield itself so upstream DoH / DoT / UDP lookups never loop into TUN.
        try {
            builder.addDisallowedApplication(getPackageName());
        } catch (PackageManager.NameNotFoundException ignored) {
        }

        Set<String> effectiveBypass = new HashSet<>();
        for (String entry : bypassPackages) {
            String pkg = entry == null ? "" : entry.trim();
            if (pkg.isEmpty() || pkg.equals(getPackageName()) || effectiveBypass.contains(pkg)) {
                continue;
            }
            try {
                builder.addDisallowedApplication(pkg);
                effectiveBypass.add(pkg);
            } catch (PackageManager.NameNotFoundException ignored) {
                // Package not installed on this device.
            }
        }

        if (bypassUpdate && effectiveBypass.equals(appliedBypass)) return;
        stopTunnelOnLifecycleThread();

        if (!NATIVE_LOADED) {
            Log.e(TAG, "libnsh.so unavailable; stopping VPN service");
            finishIfCurrent(generation, startId, true);
            return;
        }

        try {
            nativeEnsureEngineReady();
            safeApplyUpstreamConfig(upstreamId, customSdnsStamp);
        } catch (Throwable t) {
            Log.e(TAG, "nativeEnsureEngineReady failed", t);
        }

        if (lifecycleGeneration.get() != generation) {
            return;
        }

        ParcelFileDescriptor pfd = null;
        try {
            pfd = builder.establish();
        } catch (Exception e) {
            Log.e(TAG, "VpnService.Builder.establish() threw", e);
        }

        final AtomicBoolean sessionActive = new AtomicBoolean(true);
        synchronized (lifecycleGeneration) {
            if (generation != lifecycleGeneration.get()) {
                if (pfd != null) {
                    try { pfd.close(); } catch (IOException e) { Log.e(TAG, "Closing stale VPN interface", e); }
                }
                return;
            }
            if (pfd == null) {
                Log.e(TAG, "VPN consent missing or revoked");
                finishIfCurrent(generation, startId, true);
                return;
            }
            vpnInterface = pfd;
            appliedBypass = effectiveBypass;
            activeSessionFlag = sessionActive;
            running.set(true);
            notifyNativeState(true);
        }

        String freshSummary = safeGetStatsSummary();
        if (freshSummary != null && !freshSummary.isEmpty()) {
            statusBody = freshSummary;
            updateForegroundNotification(statusTitle, statusBody);
        }

        final ThreadPoolExecutor executor = new ThreadPoolExecutor(
                WORKER_POOL_SIZE,
                WORKER_POOL_SIZE,
                0L,
                TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<Runnable>(MAX_QUEUED_PACKETS),
                new ThreadPoolExecutor.DiscardPolicy()
        );
        packetExecutor = executor;

        final ParcelFileDescriptor tunPfd = pfd;
        final int sessionGen = generation;
        Thread reader = new Thread(new Runnable() {
            @Override
            public void run() {
                runPacketLoop(tunPfd, executor, sessionActive, sessionGen);
            }
        }, "AdShield-TUN-Reader");
        reader.setDaemon(true);
        readerThread = reader;
        reader.start();
    }

    private void runPacketLoop(
            ParcelFileDescriptor pfd,
            ExecutorService executor,
            final AtomicBoolean sessionActive,
            final int generation
    ) {
        try {
            FileInputStream input = new FileInputStream(pfd.getFileDescriptor());
            final FileOutputStream output = new FileOutputStream(pfd.getFileDescriptor());
            final Object writeLock = new Object();
            byte[] buffer = new byte[4096];

            while (sessionActive.get() && running.get()) {
                int read;
                try {
                    read = input.read(buffer);
                } catch (IOException e) {
                    if (sessionActive.get()) {
                        Log.w(TAG, "TUN read closed: " + e.getMessage());
                    }
                    break;
                }

                if (read < 0) {
                    break;
                }
                if (read == 0) {
                    continue;
                }

                final byte[] packet = Arrays.copyOf(buffer, read);
                try {
                    executor.execute(new Runnable() {
                        @Override
                        public void run() {
                            if (!sessionActive.get()) {
                                return;
                            }
                            try {
                                byte[] reply = nativeProcessTunPacket(packet);
                                if (reply != null && reply.length > 0 && sessionActive.get()) {
                                    synchronized (writeLock) {
                                        if (sessionActive.get()) {
                                            output.write(reply);
                                            output.flush();
                                        }
                                    }
                                    maybeRefreshStatsNotification(sessionActive);
                                }
                            } catch (Throwable t) {
                                if (sessionActive.get()) {
                                    Log.w(TAG, "DNS packet processing failed");
                                }
                            }
                        }
                    });
                } catch (RejectedExecutionException ignored) {
                }
            }
        } catch (Throwable t) {
            if (sessionActive.get()) {
                Log.w(TAG, "TUN packet loop exited unexpectedly: " + t.getClass().getSimpleName());
            }
        } finally {
            if (sessionActive.compareAndSet(true, false)) {
                enqueueLifecycle(new Runnable() {
                    @Override
                    public void run() {
                        handleUnexpectedTunnelExit(generation, sessionActive);
                    }
                });
            }
        }
    }

    private void handleUnexpectedTunnelExit(int generation, AtomicBoolean sessionActive) {
        if (activeSessionFlag != sessionActive) {
            return;
        }
        stopTunnelOnLifecycleThread();
        finishIfCurrent(generation, 0, true);
    }

    private void maybeRefreshStatsNotification(AtomicBoolean sessionActive) {
        if (!sessionActive.get() || !running.get()) {
            return;
        }
        long nowMs = SystemClock.elapsedRealtime();
        long prevMs = lastStatsNotifyMs.get();
        if (nowMs - prevMs < STATS_NOTIFICATION_INTERVAL_MS) {
            return;
        }
        if (!lastStatsNotifyMs.compareAndSet(prevMs, nowMs)) {
            return;
        }
        String summary = safeGetStatsSummary();
        if (summary != null && !summary.isEmpty() && !summary.equals(statusBody)) {
            statusBody = summary;
            updateForegroundNotification(statusTitle, statusBody);
        }
    }

    private String safeGetStatsSummary() {
        if (!NATIVE_LOADED) {
            return null;
        }
        try {
            return nativeGetStatsSummary();
        } catch (Throwable ignored) {
            return null;
        }
    }

    private void notifyNativeState(boolean active) {
        if (!NATIVE_LOADED) {
            return;
        }
        try {
            nativeOnVpnStateChanged(active);
        } catch (Throwable ignored) {
        }
    }

    private void stopTunnelOnLifecycleThread() {
        if (activeSessionFlag != null) {
            activeSessionFlag.set(false);
            activeSessionFlag = null;
        }
        appliedBypass = Collections.emptySet();
        running.set(false);

        if (vpnInterface != null) {
            try {
                vpnInterface.close();
            } catch (Exception ignored) {
            }
            vpnInterface = null;
        }

        Thread reader = readerThread;
        readerThread = null;
        if (reader != null) {
            reader.interrupt();
            try {
                reader.join(TimeUnit.SECONDS.toMillis(TEARDOWN_WAIT_SECONDS));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        ExecutorService pool = packetExecutor;
        packetExecutor = null;
        if (pool != null) {
            pool.shutdownNow();
            try {
                pool.awaitTermination(TEARDOWN_WAIT_SECONDS, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

    }

    @SuppressWarnings("deprecation")
    private void removeForegroundNotification() {
        if (Build.VERSION.SDK_INT >= 24) {
            stopForeground(STOP_FOREGROUND_REMOVE);
        } else {
            stopForeground(true);
        }
    }

    private void clearLocalData() {
        statusTitle = "AdShield";
        statusBody = "Local encrypted DNS privacy protection active";
        try {
            getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
                    .edit()
                    .clear()
                    .apply();
        } catch (Exception ignored) {
        }
        try {
            File baseDir = getFilesDir();
            if (baseDir != null) {
                deleteRecursively(new File(baseDir, VPN_STATE_DIR_NAME));
            }
        } catch (Exception ignored) {
        }
        try {
            NotificationManager manager = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (manager != null) {
                manager.cancel(NOTIFICATION_ID);
            }
        } catch (Exception ignored) {
        }
    }

    private static void deleteRecursively(File target) {
        if (target == null || !target.exists()) {
            return;
        }
        if (target.isDirectory()) {
            File[] children = target.listFiles();
            if (children != null) {
                for (File child : children) {
                    deleteRecursively(child);
                }
            }
        }
        target.delete();
    }

    private void ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID,
                    "AdShield Live Protection Status",
                    NotificationManager.IMPORTANCE_LOW
            );
            channel.setDescription("Ongoing local encrypted DNS protection status");
            channel.setShowBadge(false);
            channel.setLockscreenVisibility(Notification.VISIBILITY_SECRET);
            NotificationManager manager = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (manager != null) {
                manager.createNotificationChannel(channel);
            }
        }
    }

    @SuppressWarnings("deprecation")
    private Notification buildForegroundNotification(String title, String body) {
        ensureNotificationChannel();

        Notification.Builder builder = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);

        int appIcon = getApplicationInfo() != null ? getApplicationInfo().icon : 0;
        int smallIcon = appIcon != 0 ? appIcon : android.R.drawable.ic_lock_lock;
        int piFlags = Build.VERSION.SDK_INT >= 23
                ? (PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE)
                : PendingIntent.FLAG_UPDATE_CURRENT;

        PackageManager pm = getPackageManager();
        if (pm != null) {
            Intent launchIntent = pm.getLaunchIntentForPackage(getPackageName());
            if (launchIntent != null) {
                launchIntent.addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP);
                PendingIntent contentPi = PendingIntent.getActivity(this, NOTIFICATION_ID, launchIntent, piFlags);
                if (contentPi != null) {
                    builder.setContentIntent(contentPi);
                }
            }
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
                .build();
    }

    private void updateForegroundNotification(String title, String body) {
        NotificationManager manager = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (manager != null) {
            manager.notify(NOTIFICATION_ID, buildForegroundNotification(title, body));
        }
    }

    private void startForegroundNotification() {
        Notification notification = buildForegroundNotification(statusTitle, statusBody);
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            );
        } else {
            startForeground(NOTIFICATION_ID, notification);
        }
    }
}
