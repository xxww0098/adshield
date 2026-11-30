package android.app;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import java.io.File;

public abstract class Service extends Context {
    public static final int START_STICKY = 1;
    public static final int START_NOT_STICKY = 2;
    public static final int STOP_FOREGROUND_REMOVE = 1;

    // The platform Service inherits these concrete methods from ContextWrapper.
    @Override public String getPackageName() { return null; }
    @Override public PackageManager getPackageManager() { return null; }
    @Override public ApplicationInfo getApplicationInfo() { return null; }
    @Override public Object getSystemService(String name) { return null; }
    @Override public SharedPreferences getSharedPreferences(String name, int mode) { return null; }
    @Override public File getFilesDir() { return null; }

    public int onStartCommand(Intent intent, int flags, int startId) { return START_NOT_STICKY; }
    public void onDestroy() {}
    public final void stopSelf() {}
    public final void stopSelf(int startId) {}
    public final void startForeground(int id, Notification notification) {}
    public final void startForeground(int id, Notification notification, int foregroundServiceType) {}
    public final void stopForeground(boolean removeNotification) {}
    public final void stopForeground(int flags) {}
}
