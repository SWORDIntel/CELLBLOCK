# CorrLinks Guard

> *"There was of course no way of knowing whether you were being watched at any given moment... You had to live — did live, from habit that became instinct — in the assumption that every sound you made was overheard, and, except in darkness, every movement scrutinized."*  
> — George Orwell, *1984*

**Staying in touch with a loved one behind bars shouldn't turn your personal phone into a two-way telescreen.**

The United States locks up more of its own people than any other nation on earth bar China — roughly **1.97 million people** (**~0.58% of the entire U.S. population**, or nearly **1 in every 170 Americans**) sitting in prison, local jail, or detention/holding on any given day (Prison Policy Initiative, *Mass Incarceration: The Whole Pie*). Over a lifetime, the net is even wider: roughly **1 in 3 American adults** (**70–80 million people**) are arrested and booked at some point in their lives (FBI Interstate Identification Index / Brennan Center), and **45% of U.S. adults (~113 million people)** have had an immediate family member spend time in jail or prison (Cornell University / FWD.us, *Every Second*). That apparatus — long called the **"university of crime"** — is packed with people who are statistically there for nonviolent, drug, or petty offenses. Every serious study on recidivism agrees on one thing: keeping people connected to their families and friends on the outside is one of the strongest forces keeping them from going back.

Instead of supporting that, the prison-telecom monopoly monetizes human contact, locks families into captive proprietary apps, and treats **you** — a free citizen on the outside — as an extension of the cellblock. They already read every email and record every video visit on their own servers. That wasn't enough. They want inside your personal phone, too. **Why do they need to monitor a free person's personal device just because they want to write to someone they love?**

---

## The Receipts: Every Monitoring Feature Audited in the 4 Official APKs

We pulled all four official CorrLinks Android APKs (`com.advtechgrp.android.corrlinks` v5.1.0, `com.advtechgrp.android.corrlinksvideo` v2.1.6, `com.advtechgrp.corrlinks.chat.video` v2.9, and `com.advtechgrp.corrlinks.chat.text` v3.8.5) and audited the decompiled bytecode. Every single item below is **verified directly in the shipped binaries**.

### 1. The Remotely-Triggered Live-Logcat Wiretap (`Bugfender`)
- **What's in the APK:** Both `corrlinks.chat.video` and `corrlinks.chat.text` bundle the **Bugfender** remote-logging SDK (`api.bugfender.com`), explicitly call `Bugfender.setForceEnabled(true)`, log your **user email address on startup and login** (`"User Email On Startup"`, `"User Email on Login"`), buffer logs locally in `/data/data/<pkg>/app_bugfender/`, and hook into **Firebase Remote Config** (`enableLogcatDebuggingFor`) so the operator can remotely flip on live logcat exfiltration for targeted accounts.
- **Why do they need this info?** They don't. Why does a family messaging app need a remotely toggleable live-logcat wiretap pulling system logs straight off your personal phone to a third-party vendor? In *1984*, the telescreen had a switch only the Party could flip. Here, it's called `enableLogcatDebuggingFor`.

### 2. Ad-Tech & Cross-App Tracking Inside a Paid Captive Monopoly
- **What's in the APK:** The manifests request `com.google.android.gms.permission.AD_ID`, `android.permission.ACCESS_ADSERVICES_AD_ID`, and `android.permission.ACCESS_ADSERVICES_ATTRIBUTION`, while bundling Google App Measurement (`app-measurement.com`), Google Ad Services (`www.googleadservices.com`), and Google Syndication (`pagead2.googlesyndication.com`).
- **Why do they need this info?** You are *already paying* a captive monopoly with zero competition just to read messages from someone in prison. Why on earth do they need your advertising ID and cross-app ad-attribution profile to deliver a text message?

### 3. Persistent Background Session & Telemetry Daemons (`Firebase` + `DataTransport`)
- **What's in the APK:** All four apps register `AppMeasurementReceiver`, `AppMeasurementService`, `AppMeasurementJobService`, `SessionLifecycleService`, `TransportBackendDiscovery`, `JobInfoSchedulerService`, and `AlarmManagerSchedulerBroadcastReceiver` — quietly queueing and uploading session timelines, device metadata, and crash dumps to `crashlyticsreports-pa.googleapis.com`, `firebaselogging.googleapis.com`, `firebaselogging-pa.googleapis.com`, and `firebase-settings.crashlytics.com`.
- **Why do they need this info?** Why does Google need a permanent, background-scheduled session ledger of every time you pick up your phone to check if your partner, parent, or child wrote back?

### 4. Background Behavioral Metrics & Call-Event Harvesting (`Chime` + `CustomAnalyticsLogger`)
- **What's in the APK:** Separate from the actual WebRTC audio/video media stream, `corrlinks.chat.video` buffers SDK/app-state events in `AmazonChimeSDKEvent.db` for `data.ingest.chime.aws`, and runs its own `CustomAnalyticsLogger` + `LogUploadWorker` to batch and ship behavioral event logs in the background.
- **Why do they need this info?** Video and audio work completely fine without it — so why does a video visit you already paid for need a background worker silently shipping behavioral event batches off your phone?

### 5. The Telescreen Gatekeeper: Locking Out GrapheneOS & Private Phones
- **What's in the APK:** `corrlinks`, `corrlinks.chat.video`, and `corrlinks.chat.text` enforce **Firebase App Check backed by Google Play Integrity** server-side (`AppCheckRetryInterceptor` rejects requests with HTTP `403` and throws *"This Device is not verified. Please contact support."* unless Google's servers sign an attestation JWT). `corrlinks.chat.text` stacks **Google Pairip (`libpairipcore.so`)** on top of it.
- **Why do they need this?** Why must Google inspect and certify your phone's bootloader before you are allowed to email a family member? It locks out hardened, privacy-respecting operating systems like **GrapheneOS** (`verifiedbootstate=yellow`) purely because Google didn't sign the OS. Orwell imagined a telescreen you weren't allowed to turn off; CorrLinks goes one better — it won't even let you talk to your family unless Big Tech certifies the screen in your pocket first.

> [!IMPORTANT]
> **GrapheneOS Users: If you run GrapheneOS, the DOJ/BOP contractor's effective position is "PRIVACY FOR NONE." Because Firebase App Check rejects `verifiedbootstate=yellow` server-side, the native apps will lock you out with *"This Device is not verified"* — your only options on GrapheneOS are the web portal (`corrlinks.com` off-VPN with JS JIT enabled) or a dedicated Google-certified phone hardened with CorrLinks Guard.**

### 6. Device Fingerprinting & The Random-UUID 3-Device Cage
- **What's in the APK:** `DeviceInfoProvider` and `SettingService.getDeviceInfo()` collect your device model, OS version, ABI, screen resolution, DPI class, locale, and `Settings.Global.getString("device_name")`. Meanwhile, `storeClientDeviceId()` generates a disposable `UUID.randomUUID()` on every fresh install or cleared storage — burning through your arbitrary 3-device account cap (even on failed logins) until you're locked out with *"too many devices"*.
- **Why do they need this info?** Why does an email app need your screen DPI, ABI, locale, and global `device_name` — and why is a family member treated like a contraband smuggler for factory-resetting or upgrading their own phone? That isn't security; it's bureaucratic hostility baked into code.

### 7. Leftover Diagnostic Hooks & Unnecessary Background Reach
- **What's in the APK:** Exported/registered `DiagnosticsReceiver`, `ProfileInstallReceiver`, leftover `TestBroadcastReceiver`, and unconstrained background execution (`RUN_IN_BACKGROUND` / `RUN_ANY_IN_BACKGROUND`).
- **Why do they need this?** Why should a prison email client ever wake up in the background, read your clipboard, or expose leftover diagnostic and test receivers when you aren't even using it?

---

## The Official CorrLinks Apps (Play Store)

- **[CorrLinks](https://play.google.com/store/apps/details?id=com.advtechgrp.android.corrlinks)** (`com.advtechgrp.android.corrlinks`)  
  *The flagship email client — demands Google Play Integrity's blessing before letting you read a message, harvests your device specs, and mints a fresh random UUID every time you clear storage so it can lock you out for "too many devices."*
- **[CorrLinks Video](https://play.google.com/store/apps/details?id=com.advtechgrp.android.corrlinksvideo)** (`com.advtechgrp.android.corrlinksvideo`)  
  *The legacy video-visit app — somehow the only one of the four that doesn't require Google to certify your bootloader, though it still drags along Firebase Analytics, Crashlytics, Sessions, and DataTransport for the ride.*
- **[CorrLinks Video Chat](https://play.google.com/store/apps/details?id=com.advtechgrp.corrlinks.chat.video)** (`com.advtechgrp.corrlinks.chat.video`)  
  *The newer video-call app — pairs Firebase App Check with force-enabled Bugfender live-logcat exfiltration, logs your email on startup and login, and runs a separate Chime + custom analytics pipeline just in case recording your video visit wasn't enough.*
- **[CorrLinks Text Chat](https://play.google.com/store/apps/details?id=com.advtechgrp.corrlinks.chat.text)** (`com.advtechgrp.corrlinks.chat.text`)  
  *The maximum-security text-chat app — stacks Google Pairip (`libpairipcore.so`) on top of Firebase App Check, bundles Bugfender with a remote logcat trigger (`enableLogcatDebuggingFor`), and still asks for your Advertising ID just to send a text.*

## What CorrLinks Guard Does

**CorrLinks Guard** is a tiny (~53 KB), zero-dependency companion app for **rooted Android phones** (Magisk / KernelSU / APatch) that neuters every non-vital tracking, analytics, crash-reporting, and remote-logcat mechanism above — **without modifying or re-signing any CorrLinks APK**, so Play Integrity, Firebase App Check, Pairip, messaging, and video calls keep working.

In **v3.0**, it goes even further:
- **Molly.im-Style FCM-Free Push Replacement (`UnifiedPush` + Local SQLite Poller):** Optionally kill Google FCM inside CorrLinks too — receive instant wake-ups via **UnifiedPush** (**ntfy**, **Sunup**, **NextPush**) paired with [`tools/corrlinks-up-bridge.py`](tools/corrlinks-up-bridge.py) (*"MollySocket for CorrLinks"* IMAP-IDLE → UnifiedPush daemon), or use the zero-server 10-minute local Room SQLite unread-message poller. Why should Google get a real-time timestamp ledger of every message your loved one sends you? **Step-by-step setup guide: [`docs/UNIFIEDPUSH_SETUP.md`](docs/UNIFIEDPUSH_SETUP.md).**
- **Device ID (`clientDeviceId`) Vault:** Backs up and restores your `clientDeviceId` UUIDs (`/data/adb/corrlinks-guard-vault.conf`) across wipes and reinstalls so CorrLinks' disposable-UUID bug stops burning your 3-device account cap.
- **Un-deletable Kernel Spool Traps (`EISDIR` + `chattr +i`):** Replaces offline telemetry databases and Bugfender buffers with immutable root-owned `000` directory traps so `SQLiteOpenHelper` cannot `unlink()` and recreate them.
- **DNS-Bypass Firewall + Early-Boot & Play-Update Auto-Heal:** Blocks QUIC (`UDP 443`), DNS-over-TLS (`853`), and direct app-UID port `53` bypasses; survives reboots via `/data/adb/service.d/99-corrlinks-guard.sh` and automatically re-hardens whenever Google Play updates any CorrLinks app.

---

## Build It Yourself (Don't Trust Prebuilt APKs)

**Never blindly install a root-capable APK from the internet.** The entire app is **7 small, readable Java files** under [`src/local/guard/corrlinks/`](src/local/guard/corrlinks) with **zero external libraries, zero Gradle plugins, and zero obfuscation**. Read every line yourself in five minutes, then compile and sign it with your own key in one command:

```bash
git clone https://github.com/SWORDIntel/corrlinks-guard.git
cd corrlinks-guard
./bootstrap-and-build.sh
```

See the full step-by-step audit, build, signing, and verification guide in **[`docs/DIY_BUILD.md`](docs/DIY_BUILD.md)** (supports `--install` to push directly over ADB).

---

## Technical Breakdown

See **[`docs/TECHNICAL_BREAKDOWN.md`](docs/TECHNICAL_BREAKDOWN.md)** for the full list of supported packages, the 11 disabled components, 10 locked AppOps, local `chmod 000` spool locks, 19-domain IPv4+IPv6 hosts sinkhole, per-UID `iptables`/`ip6tables` rules, local HTTP gibberish + TLS SNI responder details, and the verified must-allow list.

## What We Couldn't Block

Honesty matters — here is what still gets through because blocking it breaks the apps:

- **Server-side monitoring:** CorrLinks' own servers still read every email and record every video call. This tool only stops the apps from spying on *your personal phone* beyond what you send them.
- **Same-host first-party metadata:** `DeviceInfoProvider` (`api-v2.corrlinks.com`) and `CustomAnalyticsLogger` / `CallStats` (`videochat.corrlinks.com`) ride over the exact same HTTPS endpoints as your actual messages and video calls, so DNS/firewall rules can't drop them without killing core functionality. *(Again: why do they need your hardware specs and behavioral event logs just to deliver a message?)*
- **Google Play Integrity / Firebase App Check / Pairip:** Verified server-side via Google-signed JWTs (`firebaseappcheck.googleapis.com`, `firebaseinstallations.googleapis.com`, `play.googleapis.com`). Blocking them triggers HTTP `403` (*"This Device is not verified"*). *(Why does Google get veto power over whether you can contact your own family?)*
- **FCM Push (`mtalk.google.com`) — *NOW OPTIONAL in v3.0*:** Left open by default, **or completely eliminated** for CorrLinks by checking **"Kill Google FCM -> Use UnifiedPush + Local Poller"** in CorrLinks Guard.

---

## Official Release Verification (SWORD Intelligence Signing Key)

Automated GitHub Actions builds ([`.github/workflows/ci-release.yml`](.github/workflows/ci-release.yml)) include Sigstore Build Provenance Attestation, `SHA256SUMS`, and are signed with the **SWORD Intelligence** 4096-bit RSA Android Release Key:

- **Certificate DN:** `CN=SWORD Intelligence, OU=Security Engineering, O=SWORD Intelligence, EMAILADDRESS=intel@swordintelligence.airforce, C=US`
- **Certificate SHA-256:** `085256d6bdad10eabf62a4819729cf034443013c1c1e71de4706a24880e0dbff`
- **Verify:** `apksigner verify --verbose --print-certs corrlinks-guard.apk` (and `gh attestation verify corrlinks-guard.apk -o SWORDIntel`)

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

---

> *"Those who would give up essential Liberty, to purchase a little temporary Safety, deserve neither Liberty nor Safety."*  
> — Benjamin Franklin, 1755
