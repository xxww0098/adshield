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
import java.util.concurrent.atomic.AtomicInteger;

public class VpnRaceTest {
    private static final List<Boolean> states = Collections.synchronizedList(new ArrayList<>());

    public static void record(boolean active) { states.add(active); }

    private static ExecutorService lifecycle(AdShieldVpnService service) throws Exception {
        Field field = AdShieldVpnService.class.getDeclaredField("lifecycleExecutor");
        field.setAccessible(true);
        return (ExecutorService) field.get(service);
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
                RandomAccessFile file = new RandomAccessFile("/dev/null", "rw");
                FileDescriptor fd = file.getFD();
                return new ParcelFileDescriptor() {
                    @Override public FileDescriptor getFileDescriptor() { return fd; }
                    @Override public void close() throws IOException { closed.incrementAndGet(); file.close(); }
                };
            } catch (IOException e) { throw new UncheckedIOException(e); }
            catch (InterruptedException e) { throw new AssertionError(e); }
        };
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
    }

    public static void main(String[] args) throws Exception {
        bypassUpdates();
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
