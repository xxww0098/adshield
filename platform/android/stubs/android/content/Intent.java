package android.content;

import java.util.ArrayList;

public class Intent {
    public static final int FLAG_ACTIVITY_SINGLE_TOP = 0x20000000;

    public Intent() {}
    public Intent(Context packageContext, Class<?> cls) {}
    public String getAction() { return null; }
    public Intent setAction(String action) { return this; }
    public Intent addFlags(int flags) { return this; }
    public boolean hasExtra(String name) { return false; }
    public String getStringExtra(String name) { return null; }
    public ArrayList<String> getStringArrayListExtra(String name) { return null; }
}
