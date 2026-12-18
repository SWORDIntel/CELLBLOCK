# CorrLinks Guard

> *"There was of course no way of knowing whether you were being watched at any given moment... You had to live — did live, from habit that became instinct — in the assumption that every sound you made was overheard, and, except in darkness, every movement scrutinized."*  
> — George Orwell, *1984*

**Staying in touch with a loved one behind bars shouldn't turn your personal phone into a two-way telescreen.**

The United States locks up more of its own people than any other nation on earth bar China — packing what has been called the **"university of crime"** with people who are statistically there for nonviolent, drug, or petty offenses. Every serious study on recidivism agrees on one thing: keeping people connected to their families and friends on the outside is one of the strongest forces keeping them from going back.

Instead of supporting that, the prison-telecom monopoly monetizes human contact, locks families into captive proprietary apps, and treats **you** — a free citizen on the outside — as an extension of the cellblock. They already read every email and record every video visit on their own servers. That wasn't enough. They want inside your personal phone, too.

---

## The Receipts: Every Monitoring Feature Audited in the 4 Official APKs

We pulled all four official CorrLinks Android APKs (`com.advtechgrp.android.corrlinks` v5.1.0, `com.advtechgrp.android.corrlinksvideo` v2.1.6, `com.advtechgrp.corrlinks.chat.video` v2.9, and `com.advtechgrp.corrlinks.chat.text` v3.8.5) and audited the decompiled bytecode. Every single item below is **verified directly in the shipped binaries**.

### 1. The Remotely-Triggered Live-Logcat Wiretap (`Bugfender`)
- **What's in the APK:** Both `corrlinks.chat.video` and `corrlinks.chat.text` bundle the **Bugfender** remote-logging SDK (`api.bugfender.com`), explicitly call `Bugfender.setForceEnabled(true)`, log your **user email address on startup and login** (`"User Email On Startup"`, `"User Email on Login"`), buffer logs locally in `/data/data/<pkg>/app_bugfender/`, and hook into **Firebase Remote Config** (`enableLogcatDebuggingFor`) so the operator can remotely flip on live logcat exfiltration for targeted accounts.
- **Why is this needed to talk to your loved one?** It isn't. A family messaging app has zero business running a remotely toggleable live-logcat wiretap straight off your personal phone to a third-party logging vendor. In *1984*, the telescreen had a switch only the Party could flip. Here, it's called `enableLogcatDebuggingFor`.

### 2. Ad-Tech & Cross-App Tracking Inside a Paid Captive Monopoly
- **What's in the APK:** The manifests request `com.google.android.gms.permission.AD_ID`, `android.permission.ACCESS_ADSERVICES_AD_ID`, and `android.permission.ACCESS_ADSERVICES_ATTRIBUTION`, while bundling Google App Measurement (`app-measurement.com`), Google Ad Services (`www.googleadservices.com`), and Google Syndication (`pagead2.googlesyndication.com`).
- **Why is this needed to talk to your loved one?** You are *already paying* a captive monopoly with zero market competition just to read messages from someone in prison. Why are advertising IDs and cross-app attribution trackers embedded in the app at all?

### 3. Persistent Background Session & Telemetry Daemons (`Firebase` + `DataTransport`)
- **What's in the APK:** All four apps register `AppMeasurementReceiver`, `AppMeasurementService`, `AppMeasurementJobService`, `SessionLifecycleService`, `TransportBackendDiscovery`, `JobInfoSchedulerService`, and `AlarmManagerSchedulerBroadcastReceiver` — quietly queueing and uploading session timelines, device metadata, and crash dumps to `crashlyticsreports-pa.googleapis.com`, `firebaselogging.googleapis.com`, `firebaselogging-pa.googleapis.com`, and `firebase-settings.crashlytics.com`.
- **Why is this needed to talk to your loved one?** It isn't. Why does Google need a permanent, background-scheduled dossier of every time you open your phone to see if your partner, parent, or child wrote back?

### 4. Background Behavioral Metrics & Call-Event Harvesting (`Chime` + `CustomAnalyticsLogger`)
- **What's in the APK:** Separate from the actual WebRTC audio/video media stream, `corrlinks.chat.video` buffers SDK/app-state events in `AmazonChimeSDKEvent.db` for `data.ingest.chime.aws`, and runs its own `CustomAnalyticsLogger` + `LogUploadWorker` to batch and ship behavioral event logs in the background.
- **Why is this needed to talk to your loved one?** Video and audio work completely fine without a background metrics pipeline tracking your app state.

### 5. The Telescreen Gatekeeper: Locking Out GrapheneOS & Private Phones
- **What's in the APK:** `corrlinks`, `corrlinks.chat.video`, and `corrlinks.chat.text` enforce **Firebase App Check backed by Google Play Integrity** server-side (`AppCheckRetryInterceptor` rejects requests with HTTP `403` and throws *"This Device is not verified. Please contact support."* unless Google's servers sign an attestation JWT). `corrlinks.chat.text` stacks **Google Pairip (`libpairipcore.so`)** on top of it.
- **Why is this needed to talk to your loved one?** It locks out hardened, privacy-respecting operating systems like **GrapheneOS** (`verifiedbootstate=yellow`) purely because Google didn't sign the bootloader. Orwell imagined a telescreen you weren't allowed to turn off; CorrLinks goes one better — it won't even let you talk to your family unless Google inspects and certifies the phone in your pocket first.

### 6. Device Fingerprinting & The Random-UUID 3-Device Cage
- **What's in the APK:** `DeviceInfoProvider` and `SettingService.getDeviceInfo()` collect your device model, OS version, ABI, screen resolution, DPI class, locale, and `Settings.Global.getString("device_name")`. Meanwhile, `storeClientDeviceId()` generates a disposable `UUID.randomUUID()` on every fresh install or cleared storage — burning through your arbitrary 3-device account cap (even on failed logins) until you're locked out with *"too many devices"*.
- **Why is this needed to talk to your loved one?** Treating a family member like a contraband smuggler because they wiped their phone, upgraded hardware, or hit a login error isn't security — it's bureaucratic hostility baked into code.

### 7. Leftover Diagnostic Hooks & Unnecessary Background Reach
- **What's in the APK:** Exported/registered `DiagnosticsReceiver`, `ProfileInstallReceiver`, leftover `TestBroadcastReceiver`, and unconstrained background execution (`RUN_IN_BACKGROUND` / `RUN_ANY_IN_BACKGROUND`).
- **Why is this needed to talk to your loved one?** An email/chat app for families shouldn't be waking up in the background, touching your clipboard, or exposing diagnostic receivers when you're not using it.

---

## What CorrLinks Guard Does

**CorrLinks Guard** is a tiny (~33 KB), zero-dependency companion app for **rooted Android phones** (Magisk / KernelSU / APatch) that neuters every non-vital tracking, analytics, crash-reporting, and remote-logcat mechanism above — **without modifying or re-signing any CorrLinks APK**, so Play Integrity, Firebase App Check, Pairip, messaging, and video calls keep working.

---

## Build It Yourself (Don't Trust Prebuilt APKs)

**Never blindly install a root-capable APK from the internet.** The entire app is **5 small, readable Java files** under [`src/local/guard/corrlinks/`](src/local/guard/corrlinks) with **zero external libraries, zero Gradle plugins, and zero obfuscation**. Read every line yourself in five minutes, then compile and sign it with your own key in one command:

```bash
git clone https://github.com/SWORDIntel/corrlinks-guard.git
cd corrlinks-guard
./bootstrap-and-build.sh
```

What [`bootstrap-and-build.sh`](bootstrap-and-build.sh) does:
1. Checks for JDK 11+ (`javac`, `keytool`, `curl`, `zip`, `unzip`) and prints exact install commands if anything is missing.
2. Uses your existing Android SDK if present, or automatically downloads Google's official Android Command-Line Tools (`build-tools;35.0.0` + `platforms;android-35`) into a gitignored, repo-local `./.android-sdk/` folder without polluting your system.
3. Compiles all 5 `.java` files via `javac --release 11` + `d8`, packages with `aapt2`, aligns with `zipalign`, generates your own local RSA-2048 signing key (`guard-release.jks`), signs with `apksigner`, and verifies the v3 signature.
4. Produces `corrlinks-guard.apk` (~33 KB). Pass `--install` to immediately push it to a connected phone (`./bootstrap-and-build.sh --install`).

---

## Technical Breakdown: What It Neuters vs. What It Preserves

### Neutered
1. **11 Telemetry & Diagnostic Components** (`pm disable`):
   - `AppMeasurementReceiver`, `AppMeasurementService`, `AppMeasurementJobService`
   - `SessionLifecycleService`
   - `TransportBackendDiscovery`, `JobInfoSchedulerService`, `AlarmManagerSchedulerBroadcastReceiver`
   - `com.bugfender.sdk.ui.FeedbackActivity`
   - `DiagnosticsReceiver`, `ProfileInstallReceiver`, `TestBroadcastReceiver`
2. **10 `AppOps` Restrictions** (`cmd appops set --user 0 <pkg> <op> ignore`):
   - `RUN_IN_BACKGROUND`, `RUN_ANY_IN_BACKGROUND`, `READ_CLIPBOARD`, `GET_USAGE_STATS`, `READ_DEVICE_IDENTIFIERS`, `READ_PHONE_STATE`, `COARSE_LOCATION`, `FINE_LOCATION`, `MONITOR_LOCATION`, `MONITOR_HIGH_POWER_LOCATION`
3. **Background Data Killswitch (`netpolicy`):**
   - Adds each CorrLinks UID to `cmd netpolicy add restrict-background-blacklist <uid>`.
4. **Local Telemetry Spool Lock (`chmod 000`):**
   - Wipes and replaces `google_app_measurement.db`, `google_app_measurement_local.db`, `com.google.android.datatransport.events`, `AmazonChimeSDKEvent.db`, and `app_bugfender` with `000` placeholder files so telemetry and logcat cannot queue offline.
5. **19-Domain IPv4 + IPv6 Hosts Sinkhole** (Magisk Systemless Hosts / KernelSU `bindhosts` inode-safe in-place write + `chcon u:object_r:system_file:s0`):
   - **Bugfender** (`api.bugfender.com`, `dashboard.bugfender.com`)
   - **Firebase Analytics / App Measurement / Ad Attribution** (`app-measurement.com`, `google-analytics.com`, `googleadservices.com`, `pagead2.googlesyndication.com`)
   - **Firebase Crashlytics / Firelog / Sessions / Remote Config** (`firebase-settings.crashlytics.com`, `crashlyticsreports-pa.googleapis.com`, `firebaselogging*.googleapis.com`, `firebase-sessions.googleapis.com`, `firebaseremoteconfig*.googleapis.com`)
   - **Amazon Chime SDK metrics ingestion** (`data.ingest.chime.aws`)
   - Writes `:: <host>` alongside IPv4 entries to prevent Android `netd` IPv6 `AAAA` leaks on dual-stack networks.
6. **Per-UID `iptables` / `ip6tables` (`CORRLINKS_GUARD` chain):**
   - Auto-detects `iptables-legacy` vs `iptables` vs `iptables-nft` (works on kernel 4.19 devices like Samsung Galaxy A12 as well as modern kernels).
   - Blocks QUIC (UDP 443) per CorrLinks UID (leaves WebRTC/STUN/TURN video ports untouched).
   - In **Sinkhole Mode (`127.0.0.2`)**, NAT-redirects `-d 127.0.0.2/32` TCP 80→18080 and 443→18443 strictly for CorrLinks UIDs.
7. **Local Loopback Gibberish & TLS SNI Sinkhole (`SinkholeService`):**
   - **HTTP `:18080`:** Drains POST bodies and returns `200 OK` with SDK-specific valid/gibberish JSON (`log_limit: 0` for Bugfender, `collect_reports: false` for Crashlytics settings, `nextRequestWaitMillis: "86400000"` for Firelog/Measurement/Analytics, `NO_CHANGE` for Remote Config) so SDKs purge their retry queues instead of hammering the network.
   - **TLS `:18443`:** Pure-Java TLS 1.0–1.3 ClientHello SNI parser logs the exact blocked hostname live and returns an immediate TLS Fatal Alert (`handshake_failure`) for <1 ms fail-fast with zero hang.

### Preserved (Verified by Built-in `Self-Test`)
- Core CorrLinks APIs (`api-v2.corrlinks.com`, `videochat.corrlinks.com`, `broker.corrlinks.com`)
- Amazon Chime media/signaling/TURN hosts (`*.chime.aws` except `data.ingest.chime.aws`)
- Firebase App Check (`firebaseappcheck.googleapis.com`) & Firebase Installations (`firebaseinstallations.googleapis.com`)
- Google Play Integrity, Pairip, Play Billing, and FCM push notifications (`fcm*.googleapis.com`, `mtalk.google.com`)
- `WorkManager` `SystemJobService` and auth DataStore (`corrlinks_app_prefs.preferences_pb`)

---

## Prebuilt Release & Usage

If you prefer the prebuilt release APK instead of running `./bootstrap-and-build.sh`, grab `corrlinks-guard.apk` from [Releases](../../releases) and install on your rooted Android phone (Android 9+ / API 28+; Magisk Systemless Hosts or KernelSU `bindhosts` recommended):

```bash
adb install -r corrlinks-guard.apk
```

1. Open **CorrLinks Guard** and grant root (`su`).
2. Choose **`127.0.0.2 Sinkhole`** (local gibberish/SNI responder) or **`0.0.0.0 Hard Block`**.
3. Tap **Apply Lockdown**.
4. Tap **Self-Test** to verify no must-allow endpoints are blocked and that both loopback listeners respond cleanly.
5. Tap **Restore Defaults** at any time for a clean, zero-residue revert.

If you prefer blocking hosts via AdAway, RethinkDNS, NextDNS, or Pi-hole, see [`hosts/corrlinks-telemetry-hosts.txt`](hosts/corrlinks-telemetry-hosts.txt).
