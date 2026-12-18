package local.guard.corrlinks;

public final class GuardConfig {
    public static final String VERSION = "2.0.0";
    public static final String PREFS_NAME = "corrlinks_guard_prefs";
    public static final String PREF_MODE = "sinkhole_mode";

    public enum SinkholeMode {
        GIBBERISH_SINKHOLE("127.0.0.2", "127.0.0.2 Gibberish Sinkhole"),
        HARD_BLOCK("0.0.0.0", "0.0.0.0 Hard Block");

        public final String targetIp;
        public final String label;

        SinkholeMode(String targetIp, String label) {
            this.targetIp = targetIp;
            this.label = label;
        }

        public static SinkholeMode fromName(String name) {
            if (HARD_BLOCK.name().equals(name)) return HARD_BLOCK;
            return GIBBERISH_SINKHOLE;
        }
    }

    public static final String SINKHOLE_IP = "127.0.0.2";
    public static final int SINKHOLE_HTTP_PORT = 18080;
    public static final int SINKHOLE_TLS_PORT  = 18443;
    public static final String IPTABLES_CHAIN  = "CORRLINKS_GUARD";
    public static final String HOSTS_BEGIN     = "# BEGIN CORRLINKS-GUARD";
    public static final String HOSTS_END       = "# END CORRLINKS-GUARD";

    public static final String[] PACKAGES = new String[] {
        "com.advtechgrp.android.corrlinks",
        "com.advtechgrp.android.corrlinksvideo",
        "com.advtechgrp.corrlinks.chat.video",
        "com.advtechgrp.corrlinks.chat.text"
    };

    // Safe to disable without breaking login, messaging, video calls, Play Integrity, App Check, Pairip, or FCM.
    public static final String[] TELEMETRY_COMPONENTS = new String[] {
        "com.google.android.gms.measurement.AppMeasurementReceiver",
        "com.google.android.gms.measurement.AppMeasurementService",
        "com.google.android.gms.measurement.AppMeasurementJobService",
        "com.google.firebase.sessions.SessionLifecycleService",
        "com.google.android.datatransport.runtime.backends.TransportBackendDiscovery",
        "com.google.android.datatransport.runtime.scheduling.jobscheduling.JobInfoSchedulerService",
        "com.google.android.datatransport.runtime.scheduling.jobscheduling.AlarmManagerSchedulerBroadcastReceiver",
        "com.bugfender.sdk.ui.FeedbackActivity",
        "androidx.work.impl.diagnostics.DiagnosticsReceiver",
        "androidx.profileinstaller.ProfileInstallReceiver",
        "com.advtechgrp.android.corrlinks.TestBroadcastReceiver"
    };

    public static final String[] RESTRICTED_APPOPS = new String[] {
        "RUN_IN_BACKGROUND",
        "RUN_ANY_IN_BACKGROUND",
        "READ_CLIPBOARD",
        "GET_USAGE_STATS",
        "READ_DEVICE_IDENTIFIERS",
        "READ_PHONE_STATE",
        "COARSE_LOCATION",
        "FINE_LOCATION",
        "MONITOR_LOCATION",
        "MONITOR_HIGH_POWER_LOCATION"
    };

    // Third-party telemetry, crash reporting, remote logcat, ad attribution, and Chime metrics ingestion.
    public static final String[] BLOCKED_HOSTS = new String[] {
        "api.bugfender.com",
        "dashboard.bugfender.com",
        "app-measurement.com",
        "www.google-analytics.com",
        "ssl.google-analytics.com",
        "analytics.google.com",
        "www.googleadservices.com",
        "pagead2.googlesyndication.com",
        "firebase-settings.crashlytics.com",
        "e.crashlytics.com",
        "settings.crashlytics.com",
        "reports.crashlytics.com",
        "crashlyticsreports-pa.googleapis.com",
        "firebaselogging-pa.googleapis.com",
        "firebaselogging.googleapis.com",
        "firebase-sessions.googleapis.com",
        "firebaseremoteconfig.googleapis.com",
        "firebaseremoteconfigrealtime.googleapis.com",
        "data.ingest.chime.aws"
    };

    // Must NEVER appear in the hosts blocklist (verified by Self-Test).
    public static final String[] MUST_ALLOW_HOSTS = new String[] {
        "firebaseappcheck.googleapis.com",
        "firebaseinstallations.googleapis.com",
        "fcm.googleapis.com",
        "fcmregistrations.googleapis.com",
        "mtalk.google.com",
        "play.googleapis.com",
        "api-v2.corrlinks.com",
        "videochat.corrlinks.com",
        "broker.corrlinks.com"
    };

    // Local telemetry spool paths relative to /data/data/<pkg> to wipe before locking.
    public static final String[] SPOOL_WIPE_GLOBS = new String[] {
        "databases/google_app_measurement.db*",
        "databases/google_app_measurement_local.db*",
        "databases/com.google.android.datatransport.events*",
        "databases/AmazonChimeSDKEvent.db*",
        "app_bugfender",
        "files/bugfender*",
        "files/.com.google.firebase.crashlytics*",
        "files/datastore/firebaseSessions",
        "shared_prefs/bugfender.preferences.xml",
        "shared_prefs/bugfender.device.key.xml",
        "shared_prefs/com.google.android.gms.measurement.prefs.xml",
        "shared_prefs/com.google.firebase.crashlytics.xml",
        "shared_prefs/com.crashlytics.prefs.xml"
    };

    // Replaced with chmod 000 files so SDKs cannot queue events offline.
    public static final String[] SPOOL_LOCK_FILES = new String[] {
        "databases/google_app_measurement.db",
        "databases/google_app_measurement_local.db",
        "databases/com.google.android.datatransport.events",
        "databases/AmazonChimeSDKEvent.db",
        "app_bugfender"
    };

    private GuardConfig() {}
}
