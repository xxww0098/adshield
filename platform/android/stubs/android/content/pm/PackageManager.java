package android.content.pm;

import android.content.Intent;

public abstract class PackageManager {
    public static class NameNotFoundException extends Exception {}
    public abstract Intent getLaunchIntentForPackage(String packageName);
}
