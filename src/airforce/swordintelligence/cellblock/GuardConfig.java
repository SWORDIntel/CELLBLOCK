package airforce.swordintelligence.cellblock;

public final class GuardConfig {
    public static final String APP_NAME = "CELLBLOCK";
    public static final String VERSION = "3.1.0";
    public static final String PREFS_NAME = "cellblock_prefs";
    public static final String PREF_MODE = "sinkhole_mode";
    public static final String PREF_ACTIVE = "lockdown_active";
    public static final String PREF_KILL_FCM = "kill_fcm_foss_push";
    public static final String PREF_UP_TOKEN = "unifiedpush_token";
    public static final String PREF_UP_ENDPOINT = "unifiedpush_endpoint";
    public static final String PREF_UP_DISTRIBUTOR = "unifiedpush_distributor";
    public static final String PREF_LAST_MAIL_MARKER = "last_unread_mail_marker";
    public static final String PREF_LAST_CHAT_MARKER = "last_unread_chat_marker";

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
    public static final long FOSS_POLL_INTERVAL_MS = 10L * 60L * 1000L; // 10 minutes
    public static final String IPTABLES_CHAIN  = "CELLBLOCK_GUARD";
    public static final String LEGACY_CHAIN    = "CORRLINKS_GUARD";
    public static final String HOSTS_BEGIN     = "# BEGIN CELLBLOCK";
    public static final String HOSTS_END       = "# END CELLBLOCK";
    public static final String LEGACY_HOSTS_BEGIN = "# BEGIN CORRLINKS-GUARD";
    public static final String LEGACY_HOSTS_END   = "# END CORRLINKS-GUARD";
    public static final String BOOT_SCRIPT_PATH = "/data/adb/service.d/99-cellblock.sh";
    public static final String LEGACY_BOOT_SCRIPT = "/data/adb/service.d/99-corrlinks-guard.sh";
    public static final String VAULT_PATH       = "/data/adb/cellblock-vault.conf";
    public static final String LEGACY_VAULT_PATH = "/data/adb/corrlinks-guard-vault.conf";

    public static final String PKG_CORRLINKS    = "com.advtechgrp.android.corrlinks";
    public static final String PKG_VIDEO_LEGACY = "com.advtechgrp.android.corrlinksvideo";
    public static final String PKG_CHAT_VIDEO   = "com.advtechgrp.corrlinks.chat.video";
    public static final String PKG_CHAT_TEXT    = "com.advtechgrp.corrlinks.chat.text";

    public static final String[] PACKAGES = new String[] {
        PKG_CORRLINKS,
        PKG_VIDEO_LEGACY,
        PKG_CHAT_VIDEO,
        PKG_CHAT_TEXT
    };

    public static boolean isTargetPackage(String pkg) {
        if (pkg == null) return false;
        for (String p : PACKAGES) {
            if (p.equals(pkg)) return true;
        }
        return false;
    }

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

    // Disabled inside CorrLinks packages ONLY when "Kill FCM (UnifiedPush / FOSS Poller)" is enabled.
    public static final String[] FCM_COMPONENTS = new String[] {
        "com.google.firebase.iid.FirebaseInstanceIdReceiver",
        "com.google.firebase.messaging.FirebaseMessagingService",
        "com.advtechgrp.android.corrlinks.services.CloudMessagingService",
        "com.advtechgrp.android.corrlinks.services.SavePushNotificationPreferencesService",
        "com.advtechgrp.corrlinks.chat.video.notification.FirebaseNotificationService",
        "com.advtechgrp.corrlinks.chat.text.notification.MyFirebaseMessagingService"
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

    // Additional FCM registration endpoint sinkholed when Kill FCM mode is enabled.
    public static final String[] FCM_BLOCKED_HOSTS = new String[] {
        "fcmregistrations.googleapis.com"
    };

    // Must NEVER appear in the hosts blocklist (verified by Self-Test).
    public static final String[] MUST_ALLOW_HOSTS = new String[] {
        "firebaseappcheck.googleapis.com",
        "firebaseinstallations.googleapis.com",
        "play.googleapis.com",
        "api-v2.corrlinks.com",
        "videochat.corrlinks.com",
        "broker.corrlinks.com"
    };

    // Local telemetry spool paths relative to /data/user/<userId>/<pkg> to wipe before locking.
    public static final String[] SPOOL_WIPE_GLOBS = new String[] {
        "databases/google_app_measurement.db*",
        "databases/google_app_measurement_local.db*",
        "databases/com.google.android.datatransport.events*",
        "databases/AmazonChimeSDKEvent.db*",
        "app_bugfender",
        "files/bugfender*",
        "files/.com.google.firebase.crashlytics*",
        "files/datastore/firebaseSessions",
        "files/frc_*",
        "shared_prefs/bugfender.preferences.xml",
        "shared_prefs/bugfender.device.key.xml",
        "shared_prefs/com.google.android.gms.measurement.prefs.xml",
        "shared_prefs/com.google.firebase.crashlytics.xml",
        "shared_prefs/com.crashlytics.prefs.xml",
        "shared_prefs/frc_*"
    };

    // Replaced with non-empty root-owned 000 directories (+ chattr +i) so SDKs cannot open OR unlink them.
    public static final String[] SPOOL_TRAP_DIRS = new String[] {
        "databases/google_app_measurement.db",
        "databases/google_app_measurement_local.db",
        "databases/com.google.android.datatransport.events",
        "databases/AmazonChimeSDKEvent.db",
        "app_bugfender",
        "files/datastore/firebaseSessions",
        "files/.com.google.firebase.crashlytics.files.v1"
    };

    private GuardConfig() {}
}
