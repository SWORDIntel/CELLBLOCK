# DIY Build & Verification Guide

**Never blindly install a root-capable APK from the internet — including this one.**

**CELLBLOCK** is intentionally built with **zero Gradle, zero external dependencies, and zero obfuscation** — just 8 small Java files you can audit line-by-line in five minutes and compile + sign with your own key in one command.

---

## 1. Audit the Source First

The entire application lives in `AndroidManifest.xml` plus 8 Java source files:

- [`AndroidManifest.xml`](../AndroidManifest.xml) — declares only `INTERNET` (loopback `ServerSocket`s), `RECEIVE_BOOT_COMPLETED`, `FOREGROUND_SERVICE` / `FOREGROUND_SERVICE_SPECIAL_USE`, and `POST_NOTIFICATIONS`.
- [`src/airforce/swordintelligence/cellblock/GuardConfig.java`](../src/airforce/swordintelligence/cellblock/GuardConfig.java) — package list, 11 telemetry components, 6 optional FCM components, 10 AppOps, 19+1 blocked domains, must-allow domains, and spool trap paths.
- [`src/airforce/swordintelligence/cellblock/RootShell.java`](../src/airforce/swordintelligence/cellblock/RootShell.java) — `su` runner with timeout, systemless hosts resolver, multi-user UID lookup, and `iptables-legacy`/`iptables`/`iptables-nft` detection.
- [`src/airforce/swordintelligence/cellblock/HardeningEngine.java`](../src/airforce/swordintelligence/cellblock/HardeningEngine.java) — apply/restore/status, `EISDIR`+`chattr +i` spool traps, KSU OverlayFS live hosts mount fallback, `clientDeviceId` Vault, early-boot `/data/adb/service.d` installer, per-UID `CELLBLOCK_GUARD` firewall (QUIC + DoT 853 + direct DNS 53 + NAT redirect), and live `netd` DNS `Self-Test`.
- [`src/airforce/swordintelligence/cellblock/SinkholeService.java`](../src/airforce/swordintelligence/cellblock/SinkholeService.java) — local loopback HTTP `:18080` gibberish/backoff responder + pure-Java TLS `:18443` ClientHello SNI parser + 10-minute FOSS push poller loop.
- [`src/airforce/swordintelligence/cellblock/PushReplacementEngine.java`](../src/airforce/swordintelligence/cellblock/PushReplacementEngine.java) & [`UnifiedPushReceiver.java`](../src/airforce/swordintelligence/cellblock/UnifiedPushReceiver.java) — Molly.im-inspired UnifiedPush v2 connector (`ntfy`, `Sunup`, `NextPush`) + root `SyncService` trigger and read-only SQLite unread-message notifier.
- [`src/airforce/swordintelligence/cellblock/GuardReceiver.java`](../src/airforce/swordintelligence/cellblock/GuardReceiver.java) & [`MainActivity.java`](../src/airforce/swordintelligence/cellblock/MainActivity.java) — boot/Play-Store-update auto-healer and dark UI.

---

## 2. Prerequisites

You only need **JDK 11+** (`javac`, `keytool`) plus `curl`, `zip`, and `unzip`:

- **Debian / Ubuntu:**
  ```bash
  sudo apt update && sudo apt install -y openjdk-17-jdk-headless curl unzip zip adb
  ```
- **Fedora / RHEL:**
  ```bash
  sudo dnf install -y java-17-openjdk-devel curl unzip zip android-tools
  ```
- **Arch Linux:**
  ```bash
  sudo pacman -S jdk17-openjdk curl unzip zip android-tools
  ```
- **macOS (Homebrew):**
  ```bash
  brew install openjdk@17 android-platform-tools
  ```

---

## 3. One-Command Bootstrap & Build

```bash
git clone https://github.com/SWORDIntel/CELLBLOCK.git
cd CELLBLOCK
./bootstrap-and-build.sh
```

What [`bootstrap-and-build.sh`](../bootstrap-and-build.sh) does:
1. Verifies `javac`, `keytool`, `curl`, `zip`, and `unzip` are available.
2. Uses your existing Android SDK (`ANDROID_HOME`, `ANDROID_SDK_ROOT`, `~/Android/Sdk`, `~/Library/Android/sdk`, `/opt/android-sdk`) if present.
3. If no Android SDK is found, automatically downloads Google's official Android Command-Line Tools and installs `build-tools;35.0.0` + `platforms;android-35` into a gitignored, repo-local `./.android-sdk/` directory (never touches your global system paths).
4. Runs [`build.sh`](../build.sh):
   - Compiles all 8 `.java` files with `javac --release 11`.
   - Converts `.class` files to `classes.dex` with `d8 --min-api 28`.
   - Links `AndroidManifest.xml` with `aapt2`.
   - Aligns with `zipalign -f -p 4`.
   - Generates your own local RSA-2048 keystore (`cellblock-diy.jks`, gitignored) if not present.
   - Signs and verifies `cellblock.apk` with `apksigner` (APK Signature Scheme v2 + v3).

To build **and** immediately install onto a USB-connected phone:
```bash
./bootstrap-and-build.sh --install
```

---

## 4. Verify Your Built APK

Inspect the exact permissions, SDK levels, and signature of the APK you just built:

```bash
# Check permissions & manifest badging
aapt2 dump badging cellblock.apk

# Verify v2+v3 signature and print signing certificate SHA-256
# Official SWORD Intelligence CI Release SHA-256:
#   085256d6bdad10eabf62a4819729cf034443013c1c1e71de4706a24880e0dbff
apksigner verify --verbose --print-certs cellblock.apk

# Verify GitHub Sigstore build provenance (for CI release downloads)
gh attestation verify cellblock.apk -o SWORDIntel
```

---

## 5. Manual Rooted Phone Setup

1. Ensure root (`su`) is working (Magisk, KernelSU, or APatch).
2. Enable **Systemless Hosts** in Magisk (or install `bindhosts` on KernelSU/APatch) so `/system/etc/hosts` can be updated cleanly without touching `/system` or breaking AVB/Play Integrity.
3. Install your freshly built APK:
   ```bash
   adb install -r cellblock.apk
   ```
4. Open **CELLBLOCK**, grant root, select **`127.0.0.2 Sinkhole`** (or **`0.0.0.0 Hard Block`**), and tap **Apply Lockdown**.
5. Tap **Self-Test** to confirm:
   - Zero must-allow domains (App Check, Play Integrity, FCM, CorrLinks API) are blocked.
   - Both loopback listeners (`:18080` HTTP gibberish responder and `:18443` TLS SNI fast-fail) are live.
6. Tap **Restore Defaults** at any time to cleanly re-enable components, reset AppOps/netpolicy, delete spool lock files, flush & remove `CELLBLOCK_GUARD` iptables chains, and strip only the `# BEGIN CELLBLOCK` block from hosts.

---

## 6. No-App Alternative (Hosts-Only)

If you don't want to install an app at all, you can import [`hosts/cellblock-telemetry-hosts.txt`](../hosts/cellblock-telemetry-hosts.txt) directly into **AdAway**, **RethinkDNS**, **NextDNS**, or **Pi-hole**.
