package airforce.swordintelligence.cellblock;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;

import java.util.concurrent.Executors;

/**
 * Receives UnifiedPush v2 events from ntfy, Sunup, NextPush, or Conversations
 * (Molly.im / MollySocket push model — zero Google FCM).
 */
public class UnifiedPushReceiver extends BroadcastReceiver {

    public static final String ACTION_NEW_ENDPOINT = "org.unifiedpush.android.connector.NEW_ENDPOINT";
    public static final String ACTION_UNREGISTERED = "org.unifiedpush.android.connector.UNREGISTERED";
    public static final String ACTION_MESSAGE      = "org.unifiedpush.android.connector.MESSAGE";
    public static final String ACTION_REG_FAILED   = "org.unifiedpush.android.connector.REGISTRATION_FAILED";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || intent.getAction() == null) return;
        SharedPreferences prefs = context.getSharedPreferences(GuardConfig.PREFS_NAME, Context.MODE_PRIVATE);
        String expectedToken = prefs.getString(GuardConfig.PREF_UP_TOKEN, null);
        String token = intent.getStringExtra("token");
        if (expectedToken == null || !expectedToken.equals(token)) return;

        String action = intent.getAction();
        if (ACTION_NEW_ENDPOINT.equals(action)) {
            String endpoint = intent.getStringExtra("endpoint");
            if (endpoint != null && !endpoint.isEmpty()) {
                prefs.edit().putString(GuardConfig.PREF_UP_ENDPOINT, endpoint).apply();
                SinkholeService.broadcastExternalEvent(context, "[UnifiedPush] Registered endpoint: " + endpoint);
            }
            return;
        }

        if (ACTION_UNREGISTERED.equals(action) || ACTION_REG_FAILED.equals(action)) {
            prefs.edit().remove(GuardConfig.PREF_UP_ENDPOINT).apply();
            SinkholeService.broadcastExternalEvent(context, "[UnifiedPush] " + action);
            return;
        }

        if (ACTION_MESSAGE.equals(action)) {
            PendingResult pr = goAsync();
            Executors.newSingleThreadExecutor().execute(() -> {
                try {
                    String res = PushReplacementEngine.pollAndNotify(context, true);
                    SinkholeService.broadcastExternalEvent(context, "[UnifiedPush] Wake-up -> " + res);
                } finally {
                    pr.finish();
                }
            });
        }
    }
}
