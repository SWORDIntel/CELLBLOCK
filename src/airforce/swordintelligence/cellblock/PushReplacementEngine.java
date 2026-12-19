package airforce.swordintelligence.cellblock;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Molly.im / MollySocket-inspired FCM-free push replacement for CorrLinks:
 *  1. Native UnifiedPush v2 connector (works with ntfy, Sunup, NextPush, Conversations) — zero Gradle dependencies.
 *  2. Local root sync trigger + read-only SQLite unread-message watcher (works completely offline/self-contained with zero server).
 */
public final class PushReplacementEngine {

    public static final String ACTION_UP_REGISTER   = "org.unifiedpush.android.distributor.REGISTER";
    public static final String ACTION_UP_UNREGISTER = "org.unifiedpush.android.distributor.UNREGISTER";
    private static final String MSG_CHANNEL_ID      = "cellblock_foss_push";
    private static final int MSG_NOTIF_ID           = 29100;

    private PushReplacementEngine() {}

    public static List<String> findUnifiedPushDistributors(Context context) {
        List<String> out = new ArrayList<>();
        PackageManager pm = context.getPackageManager();
        Intent probe = new Intent(ACTION_UP_REGISTER);
        List<ResolveInfo> receivers = pm.queryBroadcastReceivers(probe, 0);
        if (receivers != null) {
            for (ResolveInfo ri : receivers) {
                if (ri.activityInfo != null && ri.activityInfo.packageName != null) {
                    String pkg = ri.activityInfo.packageName;
                    if (!out.contains(pkg)) out.add(pkg);
                }
            }
        }
        return out;
    }

    public static String registerUnifiedPush(Context context) {
        List<String> dists = findUnifiedPushDistributors(context);
        if (dists.isEmpty()) {
            return null;
        }
        String distributor = dists.get(0);
        SharedPreferences prefs = context.getSharedPreferences(GuardConfig.PREFS_NAME, Context.MODE_PRIVATE);
        String token = prefs.getString(GuardConfig.PREF_UP_TOKEN, null);
        if (token == null || token.isEmpty()) {
            token = UUID.randomUUID().toString();
        }
        prefs.edit()
            .putString(GuardConfig.PREF_UP_TOKEN, token)
            .putString(GuardConfig.PREF_UP_DISTRIBUTOR, distributor)
            .apply();

        // UnifiedPush v2 requires a PendingIntent extra ("pi") for distributor identity verification
        Intent dummy = new Intent("airforce.swordintelligence.cellblock.UP_VERIFY");
        dummy.setPackage(context.getPackageName());
        PendingIntent pi = PendingIntent.getBroadcast(
            context, 0, dummy, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);

        Intent reg = new Intent(ACTION_UP_REGISTER);
        reg.setPackage(distributor);
        reg.putExtra("token", token);
        reg.putExtra("application", context.getPackageName());
        reg.putExtra("pi", pi);
        reg.putExtra("messageForDistributor", "CELLBLOCK FCM-Free Push");
        context.sendBroadcast(reg);
        return distributor;
    }

    public static void unregisterUnifiedPush(Context context) {
        SharedPreferences prefs = context.getSharedPreferences(GuardConfig.PREFS_NAME, Context.MODE_PRIVATE);
        String distributor = prefs.getString(GuardConfig.PREF_UP_DISTRIBUTOR, null);
        String token = prefs.getString(GuardConfig.PREF_UP_TOKEN, null);
        if (distributor != null && token != null) {
            Intent unreg = new Intent(ACTION_UP_UNREGISTER);
            unreg.setPackage(distributor);
            unreg.putExtra("token", token);
            context.sendBroadcast(unreg);
        }
        prefs.edit().remove(GuardConfig.PREF_UP_ENDPOINT).apply();
    }

    /**
     * Triggers background CorrLinks sync as root (without FCM) and checks local Room SQLite DBs
     * for new unread messages using Android's built-in read-only SQLiteDatabase API.
     */
    public static String pollAndNotify(Context context, boolean forceNotifyOnPushWake) {
        if (!RootShell.hasRoot()) return "[push] Root unavailable for local DB poll.";

        // 1. Trigger CorrLinks native sync service via root (replaces CloudMessagingService sync wake-up)
        if (RootShell.isPackageInstalled(GuardConfig.PKG_CORRLINKS)) {
            RootShell.exec(
                "am startservice -a com.advtechgrp.android.corrlinks.services.SyncService.action.sync " +
                "-n com.advtechgrp.android.corrlinks/.services.SyncService >/dev/null 2>&1 || true", 5000);
        }

        // Brief pause if woken by real-time UnifiedPush ping so SyncService can commit new rows
        if (forceNotifyOnPushWake) {
            try { Thread.sleep(2500); } catch (InterruptedException ignored) {}
        }

        SharedPreferences prefs = context.getSharedPreferences(GuardConfig.PREFS_NAME, Context.MODE_PRIVATE);
        int myUid = android.os.Process.myUid();

        int unreadEmails = 0;
        long maxMailId = 0;
        int unreadChats = 0;
        long maxChatTs = 0;

        // 2. Inspect com.advtechgrp.android.corrlinks -> databases/corrlinks.db (messages.isUnread = 1)
        File mailScratch = new File(context.getCacheDir(), "poll_corrlinks.db");
        if (copyDbToScratch("/data/user/0/" + GuardConfig.PKG_CORRLINKS + "/databases/corrlinks.db", mailScratch, myUid)) {
            try (SQLiteDatabase db = SQLiteDatabase.openDatabase(
                    mailScratch.getAbsolutePath(), null, SQLiteDatabase.OPEN_READONLY | SQLiteDatabase.NO_LOCALIZED_COLLATORS);
                 Cursor c = db.rawQuery("SELECT COUNT(*), COALESCE(MAX(_id), 0) FROM messages WHERE isUnread = 1", null)) {
                if (c.moveToFirst()) {
                    unreadEmails = c.getInt(0);
                    maxMailId = c.getLong(1);
                }
            } catch (Exception ignored) {
            } finally {
                cleanupScratch(mailScratch);
            }
        }

        // 3. Inspect com.advtechgrp.corrlinks.chat.text -> databases/corrLinks_database (contact.unreadCount > 0)
        File chatScratch = new File(context.getCacheDir(), "poll_chat.db");
        if (copyDbToScratch("/data/user/0/" + GuardConfig.PKG_CHAT_TEXT + "/databases/corrLinks_database", chatScratch, myUid)) {
            try (SQLiteDatabase db = SQLiteDatabase.openDatabase(
                    chatScratch.getAbsolutePath(), null, SQLiteDatabase.OPEN_READONLY | SQLiteDatabase.NO_LOCALIZED_COLLATORS);
                 Cursor c = db.rawQuery("SELECT COALESCE(SUM(unreadCount), 0), COALESCE(MAX(lastMessageReceivedOn), 0) FROM contact WHERE unreadCount > 0", null)) {
                if (c.moveToFirst()) {
                    unreadChats = c.getInt(0);
                    maxChatTs = c.getLong(1);
                }
            } catch (Exception ignored) {
            } finally {
                cleanupScratch(chatScratch);
            }
        }

        long prevMailId = prefs.getLong(GuardConfig.PREF_LAST_MAIL_MARKER, 0L);
        long prevChatTs = prefs.getLong(GuardConfig.PREF_LAST_CHAT_MARKER, 0L);
        boolean newMail = unreadEmails > 0 && maxMailId > prevMailId;
        boolean newChat = unreadChats > 0 && maxChatTs > prevChatTs;

        if (maxMailId > 0) prefs.edit().putLong(GuardConfig.PREF_LAST_MAIL_MARKER, maxMailId).apply();
        if (maxChatTs > 0) prefs.edit().putLong(GuardConfig.PREF_LAST_CHAT_MARKER, maxChatTs).apply();

        if (newMail || newChat || forceNotifyOnPushWake) {
            String targetPkg = newChat ? GuardConfig.PKG_CHAT_TEXT : GuardConfig.PKG_CORRLINKS;
            int total = unreadEmails + unreadChats;
            String text = total > 0
                ? (total + " unread message(s) waiting (delivered via FOSS Push — zero Google FCM)")
                : "New CorrLinks message alert received via UnifiedPush (tap to open & sync)";
            postPrivateNotification(context, targetPkg, text);
            return "[push] Notified: unreadEmails=" + unreadEmails + " unreadChats=" + unreadChats;
        }
        return "[push] Poll ok: unreadEmails=" + unreadEmails + " unreadChats=" + unreadChats + " (no new alerts)";
    }

    private static boolean copyDbToScratch(String srcDb, File dstDb, int myUid) {
        cleanupScratch(dstDb);
        String dst = dstDb.getAbsolutePath();
        RootShell.CmdResult r = RootShell.exec(
            "if [ -f '" + srcDb + "' ]; then\n" +
            "  cp '" + srcDb + "' '" + dst + "' || exit 1\n" +
            "  [ -f '" + srcDb + "-wal' ] && cp '" + srcDb + "-wal' '" + dst + "-wal' || true\n" +
            "  [ -f '" + srcDb + "-shm' ] && cp '" + srcDb + "-shm' '" + dst + "-shm' || true\n" +
            "  chown " + myUid + ":" + myUid + " '" + dst + "'* && chmod 0600 '" + dst + "'*\n" +
            "  echo DB_COPIED\n" +
            "fi", 5000);
        return r.output.contains("DB_COPIED") && dstDb.exists();
    }

    private static void cleanupScratch(File dstDb) {
        String p = dstDb.getAbsolutePath();
        new File(p).delete();
        new File(p + "-wal").delete();
        new File(p + "-shm").delete();
    }

    private static void postPrivateNotification(Context context, String targetPkg, String text) {
        NotificationManager nm = context.getSystemService(NotificationManager.class);
        if (nm == null) return;

        NotificationChannel ch = new NotificationChannel(
            MSG_CHANNEL_ID, "CorrLinks FOSS Message Alerts", NotificationManager.IMPORTANCE_HIGH);
        ch.setDescription("FCM-free UnifiedPush & local unread message notifications");
        nm.createNotificationChannel(ch);

        Intent launch = context.getPackageManager().getLaunchIntentForPackage(targetPkg);
        if (launch == null) launch = new Intent(context, MainActivity.class);
        PendingIntent pi = PendingIntent.getActivity(
            context, 1, launch, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);

        Notification notif = new Notification.Builder(context, MSG_CHANNEL_ID)
            .setContentTitle("CELLBLOCK: Message Waiting")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_dialog_email)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setAutoCancel(true)
            .setContentIntent(pi)
            .build();

        nm.notify(MSG_NOTIF_ID, notif);
    }
}
