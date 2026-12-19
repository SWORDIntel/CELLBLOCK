package airforce.swordintelligence.cellblock;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;

import java.util.concurrent.Executors;

/**
 * Keeps lockdown alive across reboots and Google Play Store auto-updates of CorrLinks apps.
 */
public class GuardReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || intent.getAction() == null) return;
        String action = intent.getAction();

        SharedPreferences prefs = context.getSharedPreferences(GuardConfig.PREFS_NAME, Context.MODE_PRIVATE);
        boolean active = prefs.getBoolean(GuardConfig.PREF_ACTIVE, false);
        if (!active) return;

        GuardConfig.SinkholeMode mode = GuardConfig.SinkholeMode.fromName(
            prefs.getString(GuardConfig.PREF_MODE, null));
        boolean killFcm = prefs.getBoolean(GuardConfig.PREF_KILL_FCM, false);

        if (Intent.ACTION_BOOT_COMPLETED.equals(action) || Intent.ACTION_MY_PACKAGE_REPLACED.equals(action)) {
            if ((mode == GuardConfig.SinkholeMode.GIBBERISH_SINKHOLE || killFcm) && !SinkholeService.isRunning()) {
                Intent svc = new Intent(context, SinkholeService.class);
                svc.setAction(SinkholeService.ACTION_START);
                context.startForegroundService(svc);
            }
            PendingResult pr = goAsync();
            Executors.newSingleThreadExecutor().execute(() -> {
                try {
                    if (killFcm) PushReplacementEngine.registerUnifiedPush(context);
                    new HardeningEngine(null).applyAll(mode, true, false, killFcm);
                } finally {
                    pr.finish();
                }
            });
            return;
        }

        if (Intent.ACTION_PACKAGE_ADDED.equals(action) || Intent.ACTION_PACKAGE_REPLACED.equals(action)) {
            Uri data = intent.getData();
            String pkg = data != null ? data.getSchemeSpecificPart() : null;
            if (!GuardConfig.isTargetPackage(pkg)) return;

            PendingResult pr = goAsync();
            Executors.newSingleThreadExecutor().execute(() -> {
                try {
                    HardeningEngine eng = new HardeningEngine(null);
                    eng.restoreDeviceIdsFromVault(false);
                    eng.applyAll(mode, false, false, killFcm);
                } finally {
                    pr.finish();
                }
            });
        }
    }
}
