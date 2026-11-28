package android.app;

import android.content.Context;

public class Notification {
    public static final int VISIBILITY_SECRET = -1;
    public static final String CATEGORY_SERVICE = "service";

    public static class Builder {
        public Builder(Context context) {}
        public Builder(Context context, String channelId) {}
        public Builder setSmallIcon(int icon) { return this; }
        public Builder setContentTitle(CharSequence title) { return this; }
        public Builder setContentText(CharSequence text) { return this; }
        public Builder setContentIntent(PendingIntent intent) { return this; }
        public Builder addAction(int icon, CharSequence title, PendingIntent intent) { return this; }
        public Builder setOngoing(boolean ongoing) { return this; }
        public Builder setOnlyAlertOnce(boolean onlyAlertOnce) { return this; }
        public Builder setAutoCancel(boolean autoCancel) { return this; }
        public Builder setShowWhen(boolean show) { return this; }
        public Builder setVisibility(int visibility) { return this; }
        public Builder setCategory(String category) { return this; }
        public Notification build() { return new Notification(); }
    }
}
