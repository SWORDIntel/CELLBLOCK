# Technical Breakdown: What CELLBLOCK Neuters vs. What It Preserves

**CELLBLOCK** (`airforce.swordintelligence.cellblock`) operates entirely at the Android OS, component, storage, and network layers. It **never** modifies or re-signs any CorrLinks APK — because the prison-telecom backend demands Google-signed Play Integrity / Firebase App Check JWTs and Pairip integrity checks before it will even let you talk to your family.

## Supported CorrLinks Packages

- `com.advtechgrp.android.corrlinks` (CorrLinks)
- `com.advtechgrp.android.corrlinksvideo` (CorrLinks Video)
- `com.advtechgrp.corrlinks.chat.video` (CorrLinks Video Chat)
- `com.advtechgrp.corrlinks.chat.text` (CorrLinks Text Chat)

---

## What It Neuters

### 1. 11 Telemetry & Diagnostic Components (`pm disable`)
> *Why does an app whose sole job is letting you message or video-call a loved one need 11 background measurement, session, datatransport, remote-feedback, and diagnostic components registered on your phone?*

- `com.google.android.gms.measurement.AppMeasurementReceiver`
- `com.google.android.gms.measurement.AppMeasurementService`
- `com.google.android.gms.measurement.AppMeasurementJobService`
- `com.google.firebase.sessions.SessionLifecycleService`
- `com.google.android.datatransport.runtime.backends.TransportBackendDiscovery`
- `com.google.android.datatransport.runtime.scheduling.jobscheduling.JobInfoSchedulerService`
- `com.google.android.datatransport.runtime.scheduling.jobscheduling.AlarmManagerSchedulerBroadcastReceiver`
- `com.bugfender.sdk.ui.FeedbackActivity`
- `androidx.work.impl.diagnostics.DiagnosticsReceiver`
- `androidx.profileinstaller.ProfileInstallReceiver`
- `com.advtechgrp.android.corrlinks.TestBroadcastReceiver`

### 2. 10 `AppOps` Restrictions (`cmd appops set --user 0 <pkg> <op> ignore`)
> *Why would a prison email or chat client ever need to read your clipboard, query your location, inspect your app usage stats, read device/phone identifiers, or run unconstrained in the background when you aren't using it?*

- `RUN_IN_BACKGROUND`
- `RUN_ANY_IN_BACKGROUND`
- `READ_CLIPBOARD`
- `GET_USAGE_STATS`
- `READ_DEVICE_IDENTIFIERS`
- `READ_PHONE_STATE`
- `COARSE_LOCATION`
- `FINE_LOCATION`
- `MONITOR_LOCATION`
- `MONITOR_HIGH_POWER_LOCATION`

### 3. Background Data Killswitch (`netpolicy`)
> *Why should CorrLinks be allowed to phone home over your data connection when the app isn't even on screen?*

- Resolves all package UIDs across multi-user / Samsung Secure Folder profiles (`stat -c %u /data/user/*/<pkg>`) and adds each CorrLinks UID to `cmd netpolicy add restrict-background-blacklist <uid>`.

### 4. Un-Deletable Local Telemetry Spool Traps (`EISDIR` + `chmod 000` + `chattr +i`)
> *Even when offline, these SDKs quietly stockpile logcat dumps, crash state, and behavioral events on disk to ship out the next time you reconnect — and `SQLiteOpenHelper` will `unlink()` an ordinary `000` placeholder file inside its own app directory. Why do they need an offline surveillance buffer sitting on your personal phone?*

- Wipes existing telemetry/logcat/crash buffers (`google_app_measurement*.db*`, `com.google.android.datatransport.events*`, `AmazonChimeSDKEvent.db*`, `app_bugfender`, `files/.com.google.firebase.crashlytics*`, `files/datastore/firebaseSessions`, `files/frc_*`, and telemetry SharedPreferences), plus scrubs `analytics_logs_key` inside `corrlinks_app_prefs.preferences_pb` while preserving auth tokens.
- Replaces `google_app_measurement.db`, `google_app_measurement_local.db`, `com.google.android.datatransport.events`, `AmazonChimeSDKEvent.db`, `app_bugfender`, `files/datastore/firebaseSessions`, and `files/.com.google.firebase.crashlytics.files.v1` with **non-empty `root:root` `000` directory traps** (`<path>/.guard_lock`) + `chattr +i`, so `open()` fails with `EISDIR` and `unlink()`/`rmdir()` fails with `ENOTEMPTY`/`EPERM` on every Linux filesystem (`ext4` and `f2fs`).

### 5. 19-Domain IPv4 + IPv6 Hosts Sinkhole
> *Why are 19 separate third-party logging, ad-attribution, crash, remote-config, and metrics domains wired into a paid captive-monopoly app for families?*

- Resolves Magisk Systemless Hosts (`/data/adb/modules/hosts/system/etc/hosts`) or KernelSU/APatch `bindhosts`.
- Writes in-place (`cat "$TMP" > "$HOSTS"`) to preserve the live bind-mount inode, restores SELinux context via `chcon u:object_r:system_file:s0` (never `restorecon` on `/data/adb/modules/...`), and flushes `ndc resolver`.
- Writes both IPv4 (`127.0.0.2` or `0.0.0.0`) **and** IPv6 (`::`) entries to prevent Android `netd` `AAAA` leaks on dual-stack networks:
  - **Bugfender remote live-logcat exfil:** `api.bugfender.com`, `dashboard.bugfender.com` *(Why do they need a remote logcat wiretap into your phone?)*
  - **Firebase Analytics / App Measurement / Ad Attribution:** `app-measurement.com`, `www.google-analytics.com`, `ssl.google-analytics.com`, `analytics.google.com`, `www.googleadservices.com`, `pagead2.googlesyndication.com` *(Why are ad-tech trackers inside a paid prison-telecom app?)*
  - **Firebase Crashlytics / Firelog / Sessions / Remote Config:** `firebase-settings.crashlytics.com`, `e.crashlytics.com`, `settings.crashlytics.com`, `reports.crashlytics.com`, `crashlyticsreports-pa.googleapis.com`, `firebaselogging-pa.googleapis.com`, `firebaselogging.googleapis.com`, `firebase-sessions.googleapis.com`, `firebaseremoteconfig.googleapis.com`, `firebaseremoteconfigrealtime.googleapis.com` *(Why does Google need a session dossier and remote debug switch on your phone?)*
  - **Amazon Chime SDK metrics ingestion:** `data.ingest.chime.aws` *(Why does a video visit you already paid for need a separate behavioral metrics stream?)*

### 6. Per-UID `iptables` / `ip6tables` (`CELLBLOCK_GUARD` Chain) + Early-Boot Persistence
- Auto-detects `iptables-legacy` vs `iptables` vs `iptables-nft` (works on kernel 4.19 devices like Samsung Galaxy A12 as well as modern kernels).
- Blocks **QUIC (`UDP 443`)**, **DNS-over-TLS (`TCP/UDP 853`)**, and **direct app-UID DNS (`TCP/UDP 53`)** per CorrLinks UID so no embedded SDK can bypass `netd` / `/etc/hosts` (normal Android DNS goes over `/dev/socket/dnsproxyd` to `netd`, which works untouched; WebRTC/STUN/TURN video ports are also left untouched).
- In **Sinkhole Mode (`127.0.0.2`)**, NAT-redirects `-d 127.0.0.2/32` TCP `80 -> 18080` and `443 -> 18443` strictly for CorrLinks UIDs — external API IPs are never touched.
- Persists across reboots via `/data/adb/service.d/99-cellblock.sh` + `GuardReceiver` (`BOOT_COMPLETED` and `PACKAGE_REPLACED` auto-heal whenever Google Play updates any CorrLinks app).

### 7. Local Loopback Gibberish & TLS SNI Sinkhole (`SinkholeService`)
> *If the telemetry SDKs insist on phoning home, give them a polite `200 OK` full of gibberish and a 24-hour backoff — or an instant TLS fatal alert — so they purge their queues and shut up.*

- **HTTP (`127.0.0.1:18080`):** Drains POST request bodies (preventing TCP RST retry loops) and returns `HTTP/1.1 200 OK` with SDK-tailored JSON payloads so SDKs purge their local queues:
  - Bugfender: `{"status":"ok","log_limit":0,"log_enabled":false,"issue_enabled":false,"crash_reporting_enabled":false}`
  - Crashlytics settings: `{"settings_version":3,"cache_duration":86400,"features":{"collect_reports":false,"collect_anrs":false},...}`
  - Firelog / Measurement / Analytics / Chime ingest: `{"status":"ok","accepted":0,"nextRequestWaitMillis":"86400000","noise":"<rand>"}`
  - Firebase Remote Config: `{"state":"NO_CHANGE","entries":{}}`
- **TLS (`127.0.0.1:18443`):** Pure-Java TLS 1.0–1.3 ClientHello SNI parser logs the exact blocked hostname live in the UI and immediately sends a 7-byte TLS Fatal Alert (`handshake_failure`) for sub-millisecond fail-fast with zero hang.

### 8. Optional FCM-Free Push Replacement (Molly.im / UnifiedPush + Local SQLite Poller)
> *Why should Google's FCM servers receive a real-time metadata ping every single time an incarcerated family member writes to you?*

- When **"Kill Google FCM"** is enabled in CELLBLOCK:
  - Disables all 6 FCM receivers/services inside the CorrLinks apps (`FirebaseInstanceIdReceiver`, `FirebaseMessagingService`, `CloudMessagingService`, `SavePushNotificationPreferencesService`, `FirebaseNotificationService`, `MyFirebaseMessagingService`) and sinkholes `fcmregistrations.googleapis.com`.
  - **Native UnifiedPush v2 Connector (`UnifiedPushReceiver` + `PushReplacementEngine`):** Registers directly with **ntfy**, **Sunup**, **NextPush**, or **Conversations** on your phone. Pair with [`tools/cellblock-up-bridge.py`](../tools/cellblock-up-bridge.py) (*"MollySocket for CorrLinks"* — watches your email inbox via IMAP IDLE for CorrLinks alert emails and pushes a content-free UnifiedPush wake-up in <1s without ever needing your CorrLinks password or touching Cloudflare).
  - **Zero-Server Local Poller:** Also triggers CorrLinks' `SyncService` and inspects `corrlinks.db` (`messages WHERE isUnread = 1`) and `corrLinks_database` (`contact WHERE unreadCount > 0`) read-only every 10 minutes to post private local notifications with zero external server.

### 9. Device ID (`clientDeviceId`) Vault
> *Why does wiping your phone or reinstalling an app burn one of your 3 account device slots?*

- Extracts and vaults `clientDeviceId` UUIDs from `CorrLinks.xml` (`com.advtechgrp.android.corrlinks`) and Jetpack Preferences DataStore `.preferences_pb` (`corrlinks.chat.video` and `corrlinks.chat.text`) into `/data/adb/cellblock-vault.conf`, allowing 1-tap restore before login after any wipe or reinstall.

---

## What It Preserves (Verified by Built-in `Self-Test`)

- **Core CorrLinks APIs:** `api-v2.corrlinks.com`, `videochat.corrlinks.com`, `broker.corrlinks.com`, `status.corrlinks.com`
- **Amazon Chime Media / Signaling / TURN:** all `*.chime.aws` / `*.amazonaws.com` media hosts (only `data.ingest.chime.aws` is blocked)
- **Attestation & Push:** `firebaseappcheck.googleapis.com`, `firebaseinstallations.googleapis.com`, `fcm.googleapis.com`, `fcmregistrations.googleapis.com` *(optional)*, `mtalk.google.com` *(optional)*, `play.googleapis.com`, `android.clients.google.com` *(left open only because the server refuses to let you log in without Google's blessing)*
- **Core App Components & Storage:** `FirebaseInitProvider`, `ComponentDiscoveryService`, Pairip (`com.pairip.*`), `WorkManager` `SystemJobService`, and auth DataStore (`corrlinks_app_prefs.preferences_pb`)
