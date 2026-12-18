# CorrLinks Guard

**Staying in touch with a loved one behind bars shouldn't require handing a surveillance contractor root-level telemetry from your personal phone.**

In a country that locks up more of its own people than anywhere else on earth bar China — filling what has long been called the **"university of crime"** with people who are statistically there for nonviolent, drug, or petty offenses — maintaining family and community contact is one of the single strongest proven factors in keeping people from coming back. Instead of making communication accessible, the prison-telecom monopoly charges families for the privilege, locks them into captive proprietary apps, and treats **you** — a free citizen on the outside — like a suspect just for daring to email or video-call someone you care about.

They already read every message and record every call on their servers. That wasn't enough. A static reverse-engineering audit of the four official CorrLinks Android apps shows they *also* reach into your personal device with:

- **Forced remote live-logcat exfiltration (`Bugfender`):** `corrlinks.chat.video` and `corrlinks.chat.text` bundle the Bugfender SDK (`api.bugfender.com`), force-enable it, log your email address on startup and login, and wire up a Firebase Remote Config killswitch (`enableLogcatDebuggingFor`) to pull live device logs remotely.
- **Third-party ad & analytics telemetry:** Firebase Analytics / Google App Measurement (`app-measurement.com`), Google Ad Attribution (`googleadservices.com`, `googlesyndication.com`), Firebase Crashlytics, Firelog/DataTransport, Firebase Sessions, and Amazon Chime SDK metrics ingestion (`data.ingest.chime.aws`).
- **Hostility toward privacy-respecting phones:** `corrlinks`, `corrlinks.chat.video`, and `corrlinks.chat.text` enforce **Firebase App Check via Google Play Integrity** server-side (and `corrlinks.chat.text` adds **Google Pairip `libpairipcore.so`**), explicitly locking out hardened, de-Googled operating systems like **GrapheneOS** (`verifiedbootstate=yellow`). Want to email a family member? Google has to bless your bootloader first.
- **Punitive device limits:** Every fresh install or cleared storage mints a brand-new random `UUID.randomUUID()` as `clientDeviceId`, quietly burning through your arbitrary 3-device account cap — even on failed logins — until you're locked out with *"too many devices"*.

**CorrLinks Guard** is a lightweight, zero-dependency companion app for **rooted Android phones** (Magisk / KernelSU / APatch) that neuters all of that non-vital tracking, analytics, crash reporting, and remote logcat exfiltration — **without modifying or re-signing a single CorrLinks APK**, so Play Integrity, Firebase App Check, Pairip, messaging, and video calls keep working.

---

## Build It Yourself (Don't Trust Prebuilt APKs)

**You should never blindly install a root-capable APK from the internet.** The entire app is **5 small, readable Java files** under [`src/local/guard/corrlinks/`](src/local/guard/corrlinks) with **zero external libraries, zero Gradle plugins, and zero obfuscation**. Read every line yourself in five minutes, then compile and sign it with your own key in one command:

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

## Why Not Patch the CorrLinks APKs Directly?

Because CorrLinks' backend verifies cryptographically signed **Firebase App Check** JWTs minted by Google Play Integrity, and `corrlinks.chat.text` ships **Google Pairip (`libpairipcore.so`)**. Modifying and re-signing the APKs breaks `PLAY_RECOGNIZED` and trips Pairip, causing the server to reject requests with HTTP `403` (*"This Device is not verified"*).

**CorrLinks Guard** leaves the official Play Store APKs untouched and cuts off telemetry at the OS, component, storage, and network layers instead.

## Supported CorrLinks Packages

- `com.advtechgrp.android.corrlinks` (CorrLinks)
- `com.advtechgrp.android.corrlinksvideo` (CorrLinks Video)
- `com.advtechgrp.corrlinks.chat.video` (CorrLinks Video Chat)
- `com.advtechgrp.corrlinks.chat.text` (CorrLinks Text Chat)

## What It Neuters (and What It Preserves)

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
   - **Bugfender** remote logcat (`api.bugfender.com`, `dashboard.bugfender.com`)
   - **Firebase Analytics / App Measurement / Ad Attribution** (`app-measurement.com`, `google-analytics.com`, `googleadservices.com`, `pagead2.googlesyndication.com`)
   - **Firebase Crashlytics / Firelog / Sessions / Remote Config** (`firebase-settings.crashlytics.com`, `crashlyticsreports-pa.googleapis.com`, `firebaselogging*.googleapis.com`, `firebase-sessions.googleapis.com`, `firebaseremoteconfig*.googleapis.com`)
   - **Amazon Chime SDK metrics ingestion** (`data.ingest.chime.aws`)
   - Writes `:: <host>` alongside IPv4 entries to prevent Android `netd` IPv6 `AAAA` leaks on dual-stack networks.
6. **Per-UID `iptables` / `ip6tables` (`CORRLINKS_GUARD` chain):**
   - Auto-detects `iptables-legacy` vs `iptables` vs `iptables-nft` (supports kernel 4.19 devices like Samsung Galaxy A12 as well as modern kernels).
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
