import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import com.adshield.app.vpn.AdShieldVpnService;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.io.UncheckedIOException;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

public class VpnRaceTest {
    private static final List<Boolean> states = Collections.synchronizedList(new ArrayList<>());

    static {
        System.loadLibrary("nsh");
    }

    private static native int[] createSocketPair() throws IOException;
    private static native FileDescriptor wrapFd(int fd);
    private static native void closeFd(int fd);

    public static void record(boolean active) { states.add(active); }

    private static ExecutorService lifecycle(AdShieldVpnService service) throws Exception {
        Field field = AdShieldVpnService.class.getDeclaredField("lifecycleExecutor");
        field.setAccessible(true);
        return (ExecutorService) field.get(service);
    }

    private static Object field(AdShieldVpnService service, String name) throws Exception {
        Field field = AdShieldVpnService.class.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(service);
    }

    private static ParcelFileDescriptor blockingSocketTun(AtomicInteger closed, int[] peerOut) throws IOException {
        int[] fds = createSocketPair();
        FileDescriptor fd = wrapFd(fds[0]);
        if (peerOut != null) {
            peerOut[0] = fds[1];
        }
        AtomicBoolean closedOnce = new AtomicBoolean(false);
        return new ParcelFileDescriptor() {
            @Override public FileDescriptor getFileDescriptor() { return fd; }
            @Override public void close() {
                if (closedOnce.compareAndSet(false, true)) {
                    closed.incrementAndGet();
                    closeFd(fds[1]);
                    closeFd(fds[0]);
                }
            }
        };
    }

    private static Intent packages(String action, String... packages) {
        return new Intent() {
            @Override public String getAction() { return action; }
            @Override public boolean hasExtra(String key) { return AdShieldVpnService.EXTRA_BYPASS_PACKAGES.equals(key); }
            @Override public ArrayList<String> getStringArrayListExtra(String key) {
                return new ArrayList<>(List.of(packages));
            }
        };
    }

    private static void bypassUpdates() throws Exception {
        AtomicInteger opened = new AtomicInteger();
        AtomicInteger closed = new AtomicInteger();
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        VpnService.installedApplication = pkg -> !pkg.equals("missing.app");
        VpnService.establishInterface = () -> {
            opened.incrementAndGet();
            entered.countDown();
            try {
                if (!release.await(5, TimeUnit.SECONDS)) throw new AssertionError("start timed out");
                return blockingSocketTun(closed, null);
            } catch (IOException e) { throw new UncheckedIOException(e); }
            catch (InterruptedException e) { throw new AssertionError(e); }
        };
        try {
            String update = AdShieldVpnService.ACTION_UPDATE_BYPASS;
            AdShieldVpnService service = new AdShieldVpnService();
            ExecutorService executor = lifecycle(service);
            service.onStartCommand(packages(AdShieldVpnService.ACTION_START, "a.app", "b.app"), 0, 1);
            if (!entered.await(5, TimeUnit.SECONDS)) throw new AssertionError("start timed out");
            service.onStartCommand(packages(update, "b.app", "a.app"), 0, 2);
            release.countDown();
            service.onStartCommand(packages(update, " b.app ", "a.app", "a.app", "com.adshield.app", "missing.app"), 0, 3);
            executor.submit(() -> {}).get(5, TimeUnit.SECONDS);
            if (opened.get() != 1 || closed.get() != 0) throw new AssertionError("reopen interrupted the TUN");
            service.onStartCommand(packages(update), 0, 4);
            service.onStartCommand(packages(update, "missing.app"), 0, 5);
            executor.submit(() -> {}).get(5, TimeUnit.SECONDS);
            if (opened.get() != 2 || closed.get() != 1) throw new AssertionError("changed bypass must rebuild once");
            VpnService.installedApplication = pkg -> true;
            service.onStartCommand(packages(update, "missing.app"), 0, 6);
            executor.submit(() -> {}).get(5, TimeUnit.SECONDS);
            if (opened.get() != 3 || closed.get() != 2) throw new AssertionError("installed app was not bypassed");
            service.onStartCommand(packages(AdShieldVpnService.ACTION_STOP), 0, 7);
            executor.submit(() -> {}).get(5, TimeUnit.SECONDS);
            service.onStartCommand(packages(update, "a.app"), 0, 8);
            executor.submit(() -> {}).get(5, TimeUnit.SECONDS);
            if (opened.get() != 3 || closed.get() != 3) throw new AssertionError("paused update started a VPN");

            CountDownLatch pending = new CountDownLatch(1);
            executor.submit(() -> pending.await(5, TimeUnit.SECONDS));
            service.onStartCommand(packages(AdShieldVpnService.ACTION_START, "a.app"), 0, 9);
            service.onStartCommand(packages(update, "b.app"), 0, 10);
            pending.countDown();
            executor.submit(() -> {}).get(5, TimeUnit.SECONDS);
            service.onStartCommand(packages(update, "b.app"), 0, 11);
            executor.submit(() -> {}).get(5, TimeUnit.SECONDS);
            if (opened.get() != 5 || closed.get() != 4) throw new AssertionError("change during start was lost");
            service.onDestroy();
            if (!executor.awaitTermination(5, TimeUnit.SECONDS) || closed.get() != 5)
                throw new AssertionError("last descriptor left open");
            System.out.println("reopen: 1 TUN, 0 closes; changed bypass: 1 rebuild; paused update: 0 starts");
            System.out.println("newly installed package and change during queued start both applied");
        } finally {
            VpnService.installedApplication = pkg -> true;
        }
    }

    private static void unexpectedReaderExit() throws Exception {
        for (String mode : List.of("peer-eof", "dev-null-eof", "io-exception")) {
            states.clear();
            AtomicInteger closeCount = new AtomicInteger();
            int[] peer = new int[] { -1 };
            VpnService.establishInterface = () -> {
                try {
                    if (mode.equals("peer-eof")) {
                        return blockingSocketTun(closeCount, peer);
                    }
                    RandomAccessFile file = new RandomAccessFile("/dev/null", "rw");
                    FileDescriptor fd = file.getFD();
                    if (mode.equals("io-exception")) {
                        file.close();
                    }
                    return new ParcelFileDescriptor() {
                        @Override public FileDescriptor getFileDescriptor() { return fd; }
                        @Override public void close() throws IOException {
                            closeCount.incrementAndGet();
                            file.close();
                        }
                    };
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            };
            AdShieldVpnService service = new AdShieldVpnService();
            ExecutorService executor = lifecycle(service);
            try {
                service.onStartCommand(null, 0, 1);
                executor.submit(() -> {}).get(5, TimeUnit.SECONDS);
                Thread reader = (Thread) field(service, "readerThread");
                if (mode.equals("peer-eof")) {
                    if (reader == null || !reader.isAlive()) {
                        throw new AssertionError("reader should be blocking before peer EOF");
                    }
                    closeFd(peer[0]);
                }
                if (reader != null) {
                    reader.join(3000);
                    if (reader.isAlive()) {
                        throw new AssertionError(mode + " reader failed to exit");
                    }
                }
                executor.submit(() -> {}).get(5, TimeUnit.SECONDS);
                boolean running = ((AtomicBoolean) field(service, "running")).get();
                Object vpnInterface = field(service, "vpnInterface");
                Object activeFlag = field(service, "activeSessionFlag");
                if (running || vpnInterface != null || activeFlag != null || closeCount.get() != 1 ||
                        !states.equals(List.of(true, false))) {
                    throw new AssertionError(
                            mode + " running=" + running + " iface=" + vpnInterface +
                                    " closeCount=" + closeCount.get() + " states=" + states);
                }
                System.out.println("reader exit (" + mode + "): interface closed, state disconnected");
            } finally {
                service.onDestroy();
                executor.awaitTermination(5, TimeUnit.SECONDS);
            }
        }
    }

    private static void staleReaderExitDoesNotTearDownRebuiltTunnel() throws Exception {
        states.clear();
        AtomicInteger closed1 = new AtomicInteger();
        AtomicInteger closed2 = new AtomicInteger();
        int[] peer1 = new int[] { -1 };
        AtomicInteger next = new AtomicInteger();
        VpnService.establishInterface = () -> {
            try {
                if (next.getAndIncrement() == 0) {
                    return blockingSocketTun(closed1, peer1);
                }
                return blockingSocketTun(closed2, null);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        };
        AdShieldVpnService service = new AdShieldVpnService();
        ExecutorService executor = lifecycle(service);
        try {
            service.onStartCommand(packages(AdShieldVpnService.ACTION_START, "a.app"), 0, 1);
            executor.submit(() -> {}).get(5, TimeUnit.SECONDS);
            Thread reader1 = (Thread) field(service, "readerThread");
            if (reader1 == null || !reader1.isAlive()) {
                throw new AssertionError("first reader not running");
            }

            CountDownLatch blockLifecycle = new CountDownLatch(1);
            executor.submit(() -> {
                try {
                    if (!blockLifecycle.await(5, TimeUnit.SECONDS)) {
                        throw new AssertionError("lifecycle gate timed out");
                    }
                } catch (InterruptedException e) {
                    throw new AssertionError(e);
                }
            });
            service.onStartCommand(packages(AdShieldVpnService.ACTION_UPDATE_BYPASS, "b.app"), 0, 2);
            closeFd(peer1[0]);
            reader1.join(3000);
            if (reader1.isAlive()) {
                throw new AssertionError("first reader did not exit after peer EOF");
            }
            blockLifecycle.countDown();
            executor.submit(() -> {}).get(5, TimeUnit.SECONDS);

            boolean running = ((AtomicBoolean) field(service, "running")).get();
            Object vpnInterface = field(service, "vpnInterface");
            if (!running || vpnInterface == null || closed1.get() != 1 || closed2.get() != 0 ||
                    !states.equals(List.of(true, true))) {
                throw new AssertionError(
                        "stale reader tore down rebuilt tunnel: running=" + running +
                                " iface=" + vpnInterface + " closed1=" + closed1.get() +
                                " closed2=" + closed2.get() + " states=" + states);
            }
            System.out.println("stale reader exit ignored after bypass rebuild");
        } finally {
            service.onDestroy();
            if (!executor.awaitTermination(5, TimeUnit.SECONDS) || closed2.get() != 1 ||
                    states.isEmpty() || states.get(states.size() - 1)) {
                throw new AssertionError("rebuilt tunnel teardown failed: closed2=" + closed2.get() + " states=" + states);
            }
        }
    }

    public static void main(String[] args) throws Exception {
        bypassUpdates();
        unexpectedReaderExit();
        staleReaderExitDoesNotTearDownRebuiltTunnel();
        for (String action : List.of("stop", "revoke", "destroy")) {
            states.clear();
            CountDownLatch entered = new CountDownLatch(1);
            CountDownLatch release = new CountDownLatch(1);
            AtomicInteger closed = new AtomicInteger();
            VpnService.establishInterface = () -> {
                entered.countDown();
                try {
                    if (!release.await(5, TimeUnit.SECONDS)) throw new AssertionError("release timed out");
                } catch (InterruptedException e) { throw new AssertionError(e); }
                return new ParcelFileDescriptor() {
                    @Override public void close() { closed.incrementAndGet(); }
                };
            };
            AdShieldVpnService service = new AdShieldVpnService();
            ExecutorService executor = lifecycle(service);
            service.onStartCommand(null, 0, 1);
            if (!entered.await(5, TimeUnit.SECONDS)) throw new AssertionError("start timed out");
            if (action.equals("stop")) {
                service.onStartCommand(new Intent() {
                    @Override public String getAction() { return AdShieldVpnService.ACTION_STOP; }
                }, 0, 2);
            } else if (action.equals("revoke")) {
                service.onRevoke();
            } else {
                service.onDestroy();
            }
            release.countDown();
            if (!action.equals("destroy")) executor.submit(() -> {}).get(5, TimeUnit.SECONDS);
            if (!action.equals("destroy")) service.onDestroy();
            if (!executor.awaitTermination(5, TimeUnit.SECONDS) || closed.get() != 1 ||
                    states.isEmpty() || states.contains(true)) {
                throw new AssertionError(action + " closed=" + closed + " states=" + states);
            }
            System.out.println(action + " during establish: descriptor closed, final state inactive");
        }
    }
}
