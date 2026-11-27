package android.net;

import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.ParcelFileDescriptor;

public class VpnService extends Service {
    public static Intent prepare(Context context) { return null; }
    public void onRevoke() {}

    public class Builder {
        public Builder setSession(String session) { return this; }
        public Builder setMtu(int mtu) { return this; }
        public Builder setBlocking(boolean blocking) { return this; }
        public Builder setMetered(boolean isMetered) { return this; }
        public Builder addAddress(String address, int prefixLength) { return this; }
        public Builder addRoute(String address, int prefixLength) { return this; }
        public Builder addDnsServer(String address) { return this; }
        public Builder addDisallowedApplication(String packageName) throws PackageManager.NameNotFoundException {
            return this;
        }
        public ParcelFileDescriptor establish() { return null; }
    }
}
