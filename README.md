# CorrLinks Guard

A lightweight, zero-dependency Android companion app for **rooted phones** (Magisk / KernelSU / APatch) that neuters non-vital tracking, analytics, crash reporting, and remote logcat exfiltration across the CorrLinks app suite — **without modifying or re-signing any CorrLinks APK**, so you can still pass Play Integrity / Firebase App Check / Pairip and stay in touch with your loved ones.

## Why Not Patch the CorrLinks APKs Directly?

CorrLinks' mobile apps (`com.advtechgrp.android.corrlinks`, `com.advtechgrp.corrlinks.chat.video`, and `com.advtechgrp.corrlinks.chat.text`) enforce **Firebase App Check backed by Google Play Integrity** server-side (and `corrlinks.chat.text` additionally ships Google Pairip `libpairipcore.so`). Re-signing a modified APK breaks `PLAY_RECOGNIZED` and triggers tamper checks, rendering the app unusable.

**CorrLinks Guard** leaves the official Play Store APKs completely untouched and neuters telemetry at the OS, component, storage, and network layers instead.

## Supported CorrLinks Packages

- `com.advtechgrp.android.corrlinks` (CorrLinks)
- `com.advtechgrp.android.corrlinksvideo` (CorrLinks Video)
- `com.advtechgrp.corrlinks.chat.video` (CorrLinks Video Chat)
- `com.advtechgrp.corrlinks.chat.text` (CorrLinks Text Chat)

## What It Blocks (and What It Preserves)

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
   - Wipes and replaces `google_app_measurement.db`, `google_app_measurement_local.db`, `com.google.android.datatransport.events`, `AmazonChimeSDKEvent.db`, and `app_bugfender` with `000` placeholder files so telemetry/logcat cannot queue offline.
5. **19-Domain IPv4 + IPv6 Hosts Sinkhole** (Magisk Systemless Hosts / KernelSU `bindhosts` inode-safe in-place write + `chcon u:object_r:system_file:s0`):
   - **Bugfender** remote logcat (`api.bugfender.com`, `dashboard.bugfender.com`)
   - **Firebase Analytics / App Measurement / Ad Attribution** (`app-measurement.com`, `google-analytics.com`, `googleadservices.com`, `pagead2.googlesyndication.com`)
   - **Firebase Crashlytics / Firelog / Sessions / Remote Config** (`firebase-settings.crashlytics.com`, `crashlyticsreports-pa.googleapis.com`, `firebaselogging*.googleapis.com`, `firebase-sessions.googleapis.com`, `firebaseremoteconfig*.googleapis.com`)
   - **Amazon Chime SDK metrics ingestion** (`data.ingest.chime.aws`)
   - Writes `:: <host>` alongside IPv4 entries to prevent Android `netd` IPv6 `AAAA` leaks on dual-stack networks.
6. **Per-UID `iptables` / `ip6tables` (`CORRLINKS_GUARD` chain):**
   - Auto-detects `iptables-legacy` vs `iptables` vs `iptables-nft` (tested for Samsung Galaxy A12 / Exynos 850 / Helio P35 kernel 4.19 as well as modern kernels).
   - Blocks QUIC (UDP 443) for CorrLinks UIDs (leaves WebRTC/STUN/TURN media ports untouched).
   - In **Sinkhole Mode (`127.0.0.2`)**, NAT-redirects `-d 127.0.0.2/32` TCP 80→18080 and 443→18443 strictly for CorrLinks UIDs.
7. **Local Loopback Gibberish & TLS SNI Sinkhole (`SinkholeService`):**
   - **HTTP `:18080`:** Drains POST bodies and returns `200 OK` with SDK-specific valid/gibberish JSON (`log_limit: 0` for Bugfender, `collect_reports: false` for Crashlytics settings, `nextRequestWaitMillis: "86400000"` for Firelog/Measurement/Analytics, `NO_CHANGE` for Remote Config) so SDKs purge their retry queues.
   - **TLS `:18443`:** Pure-Java TLS 1.0–1.3 ClientHello SNI parser logs the exact blocked hostname live and returns an immediate TLS Fatal Alert (`handshake_failure`) for <1 ms fail-fast with zero hang.

### Preserved (Verified by Built-in `Self-Test`)
- Core CorrLinks APIs (`api-v2.corrlinks.com`, `videochat.corrlinks.com`, `broker.corrlinks.com`)
- Amazon Chime media/signaling/TURN hosts (`*.chime.aws` except `data.ingest.chime.aws`)
- Firebase App Check (`firebaseappcheck.googleapis.com`) & Firebase Installations (`firebaseinstallations.googleapis.com`)
- Google Play Integrity, Pairip, Play Billing, and FCM push notifications (`fcm*.googleapis.com`, `mtalk.google.com`)
- `WorkManager` `SystemJobService` and auth DataStore (`corrlinks_app_prefs.preferences_pb`)

## Build It Yourself (Don't Trust Prebuilt APKs)

**You should never blindly install a root-capable APK from the internet.** The entire app is **5 small, readable Java files** under [`src/local/guard/corrlinks/`](src/local/guard/corrlinks) with **zero external libraries, zero Gradle plugins, and zero obfuscation** — you can read every line in 5 minutes and compile + sign it with your own key in one command:

```bash
git clone https://github.com/SWORDIntel/corrlinks-guard.git
cd corrlinks-guard
./bootstrap-and-build.sh
```

What `bootstrap-and-build.sh` does:
1. Checks for JDK 11+ (`javac`, `keytool`, `curl`, `zip`, `unzip`).
2. Uses your existing Android SDK if present, or automatically downloads Google's official Android Command-Line Tools (`build-tools;35.0.0` + `platforms;android-35`) into a repo-local `./.android-sdk/` folder without touching your system.
3. Compiles all 5 `.java` files via `javac --release 11` + `d8`, packages with `aapt2`, aligns with `zipalign`, generates your own local RSA-2048 signing key (`guard-release.jks`), signs with `apksigner`, and verifies the v3 signature.
4. Produces `corrlinks-guard.apk` (~33 KB). Pass `--install` to immediately push it to a connected phone (`./bootstrap-and-build.sh --install`).

### Prebuilt Release & Manual Install

If you prefer the prebuilt release APK, grab `corrlinks-guard.apk` from [Releases](../../releases) and install on your rooted Android phone (Android 9+ / API 28+; Magisk Systemless Hosts or KernelSU `bindhosts` recommended):

```bash
adb install -r corrlinks-guard.apk
```

Then:
1. Open **CorrLinks Guard**, grant root (`su`), choose **`127.0.0.2 Sinkhole`** or **`0.0.0.0 Hard Block`**, and tap **Apply Lockdown**.
2. Tap **Self-Test** to verify no must-allow endpoints are blocked and that both loopback listeners respond cleanly.
3. Tap **Restore Defaults** at any time for a clean, zero-residue revert.

If you prefer blocking hosts via AdAway, RethinkDNS, NextDNS, or Pi-hole, see [`hosts/corrlinks-telemetry-hosts.txt`](hosts/corrlinks-telemetry-hosts.txt).
